// SPDX-License-Identifier: AGPL-3.0-only
//! What the correspondent device reads in the message of the fan-out and keeps
//! of it, on real profiles with no fake crypto (spec section 4.5.5, "New
//! device"; ADR 0021 section 2.5; cards PS-1209 and PS-1307).
//!
//! The message starts a session, so the correspondent device opens it on an
//! empty record: the core inbox hands out the grant of the new device's own
//! mailbox with the provenance `0x01` (`BoundNotConfirmed`). The receive gate
//! keeps such a grant only from an accepted correspondent and only after one
//! fetch of the sender's `DeviceList` on the class N connection the receiver
//! reads its intro queue on, so the grant is stored by the
//! [`Receiver`](crate::Receiver) that [`Messenger::publish_inbox`] returns and
//! by no other reader: the public `open_or_link` has no directory and drops it.
//!
//! The nodes are scripted: [`Wiring`] is the node of the correspondent device,
//! which serves its mailbox and intro queue and reaches the mesh for the
//! directory, and remembers the addresses it was asked a directory connection
//! for.

use std::{
    future::{Future, ready},
    sync::{Arc, Mutex},
};

use pigeon_crypto::{
    identity_records::device_list::RemoteDevice, mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration, mailbox_write_proof::PutSigner,
    session::provenance::SessionProvenance,
};
use pigeon_net::directory::RecordKind;
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests},
};

use super::{
    SEED_B, Scene,
    mesh::{Ask, Mesh, MeshDirectory, MeshOutbound},
    opens_as_control, run,
    scene::{NAMED_NODE, OWN_NODE, clock, two_node_roles},
};
use crate::{
    contact_card::ContactCard,
    error::{IntroSendError, TransportError},
    linking::InboxOutcome,
    mailbox_vault::MailboxVault as _,
    messenger::{Delivery, Messenger},
    port::{
        DirectoryConnector, IntroNode, NodeConnector, OutboundNode, OwnIntroQueue, OwnMailboxNode,
        PutPermit, SendPermit,
    },
};

/// Class U: serves `blobs` as the own mailbox and confirms what it is asked to.
struct ServesBlobs(Vec<Vec<u8>>);

impl OwnMailboxNode for ServesBlobs {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        ready(Ok(self.0.clone()))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        ready(Ok(()))
    }
}

/// Class N: the mesh's connection, with `queue` as the own intro queue.
struct ServesIntro {
    mesh: MeshOutbound,
    queue: Vec<Vec<u8>>,
}

impl OutboundNode for ServesIntro {
    fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
        permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.mesh
            .put(mailbox, blob, write_key, timestamp_ms, permit)
    }
}

impl IntroNode for ServesIntro {
    fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), IntroSendError>> + Send {
        self.mesh.send_intro(device, blob, permit)
    }

    fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue<'_>,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        ready(Ok(self.queue.clone()))
    }

    fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue<'_>,
        names: &IntroBlobNames,
        permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.mesh.confirm_own_intro(own, names, permit)
    }
}

/// The node of the correspondent device: its own mailbox and intro queue hold
/// the blobs of the test, the directory is the mesh's, and every directory
/// connection it is asked for is remembered with its address.
#[derive(Clone)]
struct Wiring {
    mesh: Mesh,
    mailbox: Vec<Vec<u8>>,
    intro: Vec<Vec<u8>>,
    directory_dials: Arc<Mutex<Vec<String>>>,
    /// Every directory connection fails.
    directory_down: bool,
}

impl Wiring {
    /// A node whose mailbox holds `mailbox` and whose intro queue holds `intro`.
    fn holding(mesh: &Mesh, mailbox: Vec<Vec<u8>>, intro: Vec<Vec<u8>>) -> Self {
        Self {
            mesh: mesh.clone(),
            mailbox,
            intro,
            directory_dials: Arc::default(),
            directory_down: false,
        }
    }

    /// The addresses a directory connection was asked for.
    fn dials(&self) -> Vec<String> {
        self.directory_dials.lock().unwrap().clone()
    }
}

impl NodeConnector for Wiring {
    type Own = ServesBlobs;
    type Outbound = ServesIntro;

    async fn connect_own(&self, address: &str) -> Result<ServesBlobs, TransportError> {
        let _ = self.mesh.connect_own(address).await?;
        Ok(ServesBlobs(self.mailbox.clone()))
    }

    async fn connect_outbound(&self, address: &str) -> Result<ServesIntro, TransportError> {
        Ok(ServesIntro {
            mesh: self.mesh.connect_outbound(address).await?,
            queue: self.intro.clone(),
        })
    }
}

impl DirectoryConnector for Wiring {
    type Node = MeshDirectory;

    async fn connect_directory(&self, address: &str) -> Result<MeshDirectory, TransportError> {
        self.directory_dials
            .lock()
            .unwrap()
            .push(address.to_owned());
        if self.directory_down {
            return Err(TransportError::TimedOut);
        }
        self.mesh.connect_directory(address).await
    }
}

/// The scene after the fan-out: the first device of the correspondent has the
/// blob of the new device for its mailbox, and the node serves the new device's
/// records, as it does once the device published them.
struct Fanned {
    scene: Scene,
    blob: Vec<u8>,
}

impl Fanned {
    /// Runs the fan-out of a scene with one correspondent, which accepted the
    /// account of the new device when `accepted` is set.
    async fn with(accepted: bool) -> Self {
        let scene = Scene::new(&[(SEED_B, 1)]);
        run(&scene).await;
        let correspondent = &scene.correspondents[0];
        let blob = scene.mesh.stored_in(correspondent.mailbox(1)).remove(0);
        let account = scene.account.account_id().unwrap();
        if accepted {
            correspondent.profile.add_correspondent(&account).unwrap();
        }
        let records = scene.profile.published_records(&account).unwrap().unwrap();
        let (doc, list) = records.records_to_hand_out().unwrap();
        scene
            .mesh
            .serve_record(*account.as_bytes(), RecordKind::IdentityDoc, doc.to_vec());
        scene
            .mesh
            .serve_record(*account.as_bytes(), RecordKind::DeviceList, list.to_vec());
        Self { scene, blob }
    }

    /// The addresses the `DeviceList` requests about the account of the new
    /// device went to.
    fn list_asks_about_the_new_device(&self) -> Vec<String> {
        let wanted = Ask::List(*self.scene.account.account_id().unwrap().as_bytes());
        self.scene
            .mesh
            .asks()
            .into_iter()
            .filter(|(_, ask)| *ask == wanted)
            .map(|(address, _)| address)
            .collect()
    }

    /// Whether the correspondent device holds the grant of the new device.
    fn correspondent_holds_the_grant(&self) -> bool {
        let correspondent = &self.scene.correspondents[0];
        let own_account = self.scene.account.account_id().unwrap();
        // No contact yet: the first message of the new device was not opened.
        let Some(contact) = correspondent.profile.contact(&own_account).unwrap() else {
            return false;
        };
        let new_device = contact
            .device_list()
            .active_device(self.scene.profile.device_id())
            .expect("the new device is listed");
        correspondent
            .profile
            .held_grant(&new_device, &self.scene.network)
            .unwrap()
            .is_some()
    }

    /// The messenger of the correspondent device over `wiring`.
    fn correspondent_messenger(&self, wiring: &Wiring) -> Messenger<'_, Wiring> {
        let profile = &self.scene.correspondents[0].profile;
        Messenger::new(wiring.clone(), profile, clock()).unwrap()
    }
}

#[tokio::test]
async fn the_core_inbox_hands_out_the_grant_of_the_new_device_on_a_bound_record() {
    let Fanned { scene, blob } = Fanned::with(true).await;
    let correspondent = &scene.correspondents[0];
    let own_mailbox = scene.profile.load(&scene.network).unwrap().unwrap();

    // What the core inbox reads, on a copy of the sessions table.
    let mut outcome =
        correspondent
            .profile
            .open_first_message_on_a_copy(&correspondent.account, &blob, &clock());
    assert!(outcome.is_control(), "a grant-only message has no text");
    assert_eq!(outcome.provenance(), SessionProvenance::BoundNotConfirmed);
    let grant = outcome
        .take_write_grant()
        .expect("the message carries a grant");
    assert_eq!(grant.network_id(), &scene.network);
    assert_eq!(grant.mailbox_id(), &own_mailbox.mailbox_id());
    assert_eq!(
        grant.registration_version(),
        own_mailbox.registration_version()
    );
}

#[tokio::test]
async fn the_public_reader_has_no_directory_and_keeps_no_grant_of_a_bound_record() {
    let fanned = Fanned::with(true).await;
    let correspondent = &fanned.scene.correspondents[0];

    assert!(opens_as_control(correspondent, &fanned.blob).await);

    assert!(!fanned.correspondent_holds_the_grant());
    assert_eq!(
        fanned.list_asks_about_the_new_device(),
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn the_receiver_keeps_the_grant_of_the_new_device_after_one_fetch_on_the_class_n_node() {
    let fanned = Fanned::with(true).await;
    let wiring = Wiring::holding(&fanned.scene.mesh, vec![fanned.blob.clone()], Vec::new());
    let messenger = fanned.correspondent_messenger(&wiring);
    let mut receiver = messenger
        .publish_inbox(&fanned.scene.network, &two_node_roles())
        .await
        .unwrap();
    assert!(!fanned.correspondent_holds_the_grant());

    let polled = receiver.poll().await.unwrap();

    assert!(matches!(polled, Some(InboxOutcome::Control)));
    assert!(fanned.correspondent_holds_the_grant());
    assert_eq!(
        fanned.list_asks_about_the_new_device(),
        vec![NAMED_NODE.to_owned()],
        "one fetch, on the class N node and never on the class U node"
    );
    assert_eq!(wiring.dials(), vec![NAMED_NODE.to_owned()]);
    assert_ne!(NAMED_NODE, OWN_NODE);
}

#[tokio::test]
async fn a_stranger_causes_no_fetch_at_the_receiver() {
    let fanned = Fanned::with(false).await;
    let wiring = Wiring::holding(&fanned.scene.mesh, vec![fanned.blob.clone()], Vec::new());
    let messenger = fanned.correspondent_messenger(&wiring);
    let mut receiver = messenger
        .publish_inbox(&fanned.scene.network, &two_node_roles())
        .await
        .unwrap();

    let polled = receiver.poll().await.unwrap();

    assert!(matches!(polled, Some(InboxOutcome::Control)), "delivered");
    assert!(!fanned.correspondent_holds_the_grant());
    assert_eq!(
        fanned.list_asks_about_the_new_device(),
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn the_intro_queue_source_takes_the_same_confirmation() {
    let fanned = Fanned::with(true).await;
    let wiring = Wiring::holding(&fanned.scene.mesh, Vec::new(), vec![fanned.blob.clone()]);
    let messenger = fanned.correspondent_messenger(&wiring);
    let mut receiver = messenger
        .publish_inbox(&fanned.scene.network, &two_node_roles())
        .await
        .unwrap();
    let mesh = &fanned.scene.mesh;
    let (puts_before, intros_before) = (mesh.all_put_attempts(), mesh.intro_attempts());

    let polled = receiver.poll().await.unwrap();

    assert!(matches!(polled, Some(InboxOutcome::Control)));
    assert!(fanned.correspondent_holds_the_grant());
    // A message from the intro queue of an accepted correspondent's device is
    // answered with one grant-only message (spec section 4.5.5, way 2, third
    // bullet), and the answer's seal makes the first-send fetch of rule R4: a
    // second fetch of the list, after the one of the receive-side R3, both on
    // the class N node. The two rules keep two once-per-open sets.
    let answer_puts = mesh.put_addresses().split_off(puts_before);
    assert_eq!(
        answer_puts.len() + (mesh.intro_attempts() - intros_before),
        1,
        "the answer was delivered once in this poll"
    );
    assert!(answer_puts.iter().all(|address| address == NAMED_NODE));
    assert_eq!(
        fanned.list_asks_about_the_new_device(),
        vec![NAMED_NODE.to_owned(), NAMED_NODE.to_owned()],
        "the receive-side R3, then the first-send fetch of the answer's seal"
    );
}

#[tokio::test]
async fn a_directory_that_cannot_be_dialled_drops_the_grant_and_still_publishes_and_delivers() {
    let fanned = Fanned::with(true).await;
    let mut wiring = Wiring::holding(&fanned.scene.mesh, vec![fanned.blob.clone()], Vec::new());
    wiring.directory_down = true;
    let messenger = fanned.correspondent_messenger(&wiring);
    let mut receiver = messenger
        .publish_inbox(&fanned.scene.network, &two_node_roles())
        .await
        .expect("a dial failure is no error of publish_inbox");

    let polled = receiver.poll().await.unwrap();

    assert!(matches!(polled, Some(InboxOutcome::Control)), "delivered");
    assert!(!fanned.correspondent_holds_the_grant());
    assert_eq!(
        fanned.list_asks_about_the_new_device(),
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn the_correspondent_writes_to_the_new_device_by_put_with_no_intro() {
    let fanned = Fanned::with(true).await;
    let scene = &fanned.scene;
    let wiring = Wiring::holding(&scene.mesh, vec![fanned.blob.clone()], Vec::new());
    let messenger = fanned.correspondent_messenger(&wiring);
    let mut receiver = messenger
        .publish_inbox(&scene.network, &two_node_roles())
        .await
        .unwrap();
    assert!(receiver.poll().await.unwrap().is_some());
    assert!(fanned.correspondent_holds_the_grant());
    // One node that does both classes, in the form a card carries.
    let node = format!("/ip4/10.0.0.9/tcp/4001/p2p/{}", libp2p::PeerId::random());
    let card = ContactCard::new(&scene.account.account_id().unwrap(), &[node]).unwrap();
    let intros_before = scene.mesh.intro_attempts();
    let own_mailbox = scene.profile.load(&scene.network).unwrap().unwrap();

    let report = messenger
        .send(&mut receiver, &card, &scene.network, b"hello new device")
        .await
        .unwrap();

    assert!(
        matches!(report.devices(), [(_, Delivery::Put)]),
        "{:?}",
        report.devices()
    );
    assert_eq!(
        scene.mesh.intro_attempts(),
        intros_before,
        "no ReserveIntro and no PutIntro"
    );
    assert_eq!(
        scene
            .mesh
            .stored_in(*own_mailbox.mailbox_id().as_bytes())
            .len(),
        1,
        "the Put reached the mailbox of the new device"
    );
}
