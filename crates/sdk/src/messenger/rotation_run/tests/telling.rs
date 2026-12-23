// SPDX-License-Identifier: AGPL-3.0-only
//! Who is told that the write key or the node address of a mailbox changed
//! outside a round (ADR 0021 section 2.5.3): the accepted contacts and the other
//! devices of the account, armed in the transaction of the change and told by
//! one message each, which the tick sends again when a node did not take it.

use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_core::{outbox::state::DropReason, payload::OwnGrantBatch};
use pigeon_crypto::{
    account::AccountId, identity_records::device_list::RemoteDevice, mothers,
    session::record::SessionRecordAddress,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::mailbox_v1::ErrorCode;

use super::{
    SEED_B, SEED_C,
    mesh::{Event, Mesh},
    node_move::{relay_of_own_node, roles_at},
    pacing::run_on,
    scene::{Correspondent, NAMED_NODE, OWN_NODE, Scene, two_node_roles},
};
use crate::{
    error::{IntroSendError, TransportError},
    identifiers::{DeviceAuthPublicKey, NetworkId as SdkNetworkId},
    linking::{GrantSender, test_support::received_write_grant},
    mailbox_vault::{MailboxVault as _, ProvenNode, RegisteredAt as _},
    messenger::{FanoutReport, Messenger},
    port::{DirectoryConnector, NodeConnector},
    profile::{CopyRoute, QueueCopy},
    test_profile_net::address,
    test_support::mesh::{Fetch, FetchAnswer, MeshDirectory, MeshOutbound, MeshOwn},
};

/// The seed of an account that never was accepted.
const SEED_D: &[u8; 64] = mothers::provisioning_d();
const TICK: Duration = Duration::from_secs(10);

/// The own device, whose records the node serves, and one contact for each seed,
/// of one device, whose grant it holds.
fn scene_with(seeds: &[&'static [u8; 64]]) -> Scene {
    let people: Vec<_> = seeds.iter().map(|seed| (*seed, 1)).collect();
    let scene = Scene::new(b"public", &people);
    for correspondent in &scene.correspondents {
        hold_a_grant_of(&scene, correspondent);
    }
    scene.serve_own_records();
    scene
}

fn hold_a_grant_of(scene: &Scene, correspondent: &Correspondent) {
    let key = correspondent.key(1);
    let sender =
        GrantSender::of_device(&correspondent.id(), &DeviceAuthPublicKey::from_crypto(key));
    let grant = received_write_grant(scene.network.as_bytes());
    scene
        .profile
        .store_linked_device_grants(&sender, &[grant], &key)
        .unwrap();
}

fn network(scene: &Scene) -> SdkNetworkId {
    SdkNetworkId::from_proto(scene.network.clone())
}

fn own_account(scene: &Scene) -> AccountId {
    scene.account.account_id().unwrap()
}

/// `accounts` in the order the records are kept in.
fn sorted(accounts: &[AccountId]) -> Vec<[u8; 32]> {
    let mut accounts: Vec<[u8; 32]> = accounts.iter().map(|id| *id.as_bytes()).collect();
    accounts.sort_unstable();
    accounts
}

/// The accounts that are still to be told.
fn armed(scene: &Scene) -> Vec<[u8; 32]> {
    let pending = scene.profile.pending_fanouts().unwrap();
    pending
        .records
        .iter()
        .map(|record| *record.account())
        .collect()
}

/// How many messages a node took for device 1 of `correspondent`.
fn told(scene: &Scene, correspondent: &Correspondent) -> usize {
    let device = (*correspondent.id().as_bytes(), 1);
    let taken = scene.mesh.intro_recipients();
    taken.iter().filter(|taken| **taken == device).count()
}

fn force_a_rotation(scene: &Scene) {
    let rotated = scene
        .profile
        .rotate(&scene.mailbox(), &scene.clock)
        .unwrap();
    assert_eq!(rotated.registration_version(), 2);
}

/// Opens the inbox at a node that answers `DENIED` to the first registration it
/// is sent: the open makes version 2 and registers it.
async fn open_with_a_forced_rotation(scene: &Scene, messenger: &Messenger<'_, Mesh>) {
    let denied = Err(TransportError::Rejected(ErrorCode::Denied));
    scene.mesh.answer_registrations([denied]);
    messenger
        .publish_inbox(&network(scene), &two_node_roles())
        .await
        .unwrap();
    assert_eq!(scene.mesh.registrations_sent(), vec![1, 2]);
}

async fn fan_out<C: NodeConnector + DirectoryConnector>(
    scene: &Scene,
    messenger: &Messenger<'_, C>,
) -> FanoutReport {
    messenger
        .fan_out_grants(&network(scene), &two_node_roles())
        .await
        .unwrap()
}

#[test]
fn a_forced_rotation_arms_every_accepted_contact_in_its_own_transaction() {
    let scene = scene_with(&[SEED_B, SEED_C]);
    let stranger = scene.correspondent(SEED_D, 1, &[b"public".to_vec()]);
    scene.acquaint(&stranger);
    assert_eq!(armed(&scene), Vec::<[u8; 32]>::new());

    force_a_rotation(&scene);

    let [b, c] = [&scene.correspondents[0], &scene.correspondents[1]].map(Correspondent::id);
    assert_eq!(armed(&scene), sorted(&[b, c, own_account(&scene)]));
}

#[test]
fn another_address_of_the_node_arms_every_accepted_contact() {
    let scene = scene_with(&[SEED_B]);
    let mailbox = scene.mailbox();
    scene.profile.mark_at(&mailbox, OWN_NODE).unwrap();
    assert_eq!(armed(&scene), Vec::<[u8; 32]>::new());

    let moved = ProvenNode::for_tests(&relay_of_own_node()).unwrap();
    scene.profile.move_registered(&mailbox, &moved).unwrap();

    let contact = scene.correspondents[0].id();
    assert_eq!(armed(&scene), sorted(&[contact, own_account(&scene)]));
}

#[test]
fn a_contact_deleted_before_the_rotation_is_not_armed() {
    let scene = scene_with(&[SEED_B, SEED_C]);
    let [kept, deleted] =
        [&scene.correspondents[0], &scene.correspondents[1]].map(Correspondent::id);
    scene.profile.delete_contact(&deleted).unwrap();

    force_a_rotation(&scene);

    assert_eq!(armed(&scene), sorted(&[kept, own_account(&scene)]));
}

#[test]
fn a_damaged_record_of_who_was_told_never_stops_a_rotation() {
    let scene = scene_with(&[SEED_B]);
    let contact = *scene.correspondents[0].id().as_bytes();
    let damaged = [0xFF_u8, 1, 2];
    scene
        .profile
        .plant_damaged_fanout(&contact, &damaged)
        .unwrap();

    force_a_rotation(&scene);

    let pending = scene.profile.pending_fanouts().unwrap();
    assert_eq!(pending.malformed, 1);
    assert_eq!(armed(&scene), sorted(&[own_account(&scene)]));
    let stored = scene.profile.stored_fanout(&contact).unwrap();
    assert_eq!(stored.as_deref(), Some(damaged.as_slice()));
}

#[tokio::test]
async fn the_open_that_forced_the_rotation_tells_the_contacts_whose_grant_it_holds() {
    let scene = scene_with(&[SEED_B]);
    let silent = scene.correspondent(SEED_C, 1, &[b"public".to_vec()]);
    scene.befriend(&silent);

    open_with_a_forced_rotation(&scene, &scene.messenger()).await;

    assert_eq!(told(&scene, &scene.correspondents[0]), 1);
    assert_eq!(told(&scene, &silent), 0);
    assert_eq!(
        scene.mesh.asks_about(*silent.id().as_bytes()),
        0,
        "no node is asked about a contact that gets nothing"
    );
    assert_eq!(armed(&scene), Vec::<[u8; 32]>::new());
}

/// The contacts of `scene` in the order a run takes them, each kept with the
/// nodes of its card at its place in `cards`.
fn contacts_at<'scene>(scene: &'scene Scene, cards: &[&[String]]) -> Vec<&'scene Correspondent> {
    let mut contacts: Vec<&Correspondent> = scene.correspondents.iter().collect();
    contacts.sort_unstable_by_key(|contact| *contact.id().as_bytes());
    assert_eq!(contacts.len(), cards.len());
    for (contact, nodes) in contacts.iter().zip(cards) {
        let records = (
            contact.identity_doc.as_slice(),
            contact.device_list.as_slice(),
        );
        let answers = vec![records; nodes.len()];
        scene
            .profile
            .add_contact_from_card_answers(&contact.id(), &answers, nodes)
            .unwrap();
    }
    contacts
}

/// How often each of `nodes` was dialled for records.
fn dials(scene: &Scene, nodes: &[String]) -> Vec<usize> {
    let dialled = scene.mesh.directory_connections();
    nodes
        .iter()
        .map(|node| dialled.iter().filter(|address| *address == node).count())
        .collect()
}

async fn tick(scene: &Scene, messenger: &Messenger<'_, Mesh>) {
    scene.advance(TICK);
    run_on(scene, messenger).await;
}

/// Every dial of a dead node takes seconds, and the open waits for its run.
#[tokio::test]
async fn a_run_dials_one_silent_node_and_the_ticks_after_it_go_on_with_the_others() {
    let scene = scene_with(&[SEED_B, SEED_C, SEED_D]);
    let nodes = [address(7), address(8), address(9)];
    let contacts = contacts_at(&scene, &nodes.each_ref().map(std::slice::from_ref));
    for silent in &nodes[..2] {
        scene.mesh.silence(silent);
    }
    let messenger = scene.messenger();

    open_with_a_forced_rotation(&scene, &messenger).await;
    assert_eq!(dials(&scene, &nodes[..2]), [1, 0], "the open");
    tick(&scene, &messenger).await;
    assert_eq!(dials(&scene, &nodes[..2]), [1, 1], "the first tick");
    tick(&scene, &messenger).await;

    assert_eq!(told(&scene, contacts[2]), 1, "before a wait of 60 s");
    assert_eq!(scene.mesh.intro_addresses(), [nodes[2].clone()]);
    assert_eq!(armed(&scene), sorted(&[contacts[0].id(), contacts[1].id()]));

    for _tick in 1..6 {
        tick(&scene, &messenger).await;
    }
    fan_out(&scene, &messenger).await;
    assert_eq!(dials(&scene, &nodes[..2]), [1, 1], "while the wait lasts");
    scene.advance(Duration::from_mins(2));
    run_on(&scene, &messenger).await;
    assert_eq!(dials(&scene, &nodes[..2]), [2, 1], "after the wait");
}

#[tokio::test]
async fn a_contact_whose_first_node_is_silent_is_told_at_its_next_node_by_the_next_run() {
    let scene = scene_with(&[SEED_B]);
    let nodes = [address(7), address(8)];
    let contact = contacts_at(&scene, &[&nodes])[0];
    scene.mesh.silence(&nodes[0]);
    let messenger = scene.messenger();

    open_with_a_forced_rotation(&scene, &messenger).await;
    assert_eq!(told(&scene, contact), 0);
    tick(&scene, &messenger).await;

    assert_eq!(told(&scene, contact), 1);
    assert_eq!(dials(&scene, &nodes[..1]), [1]);
}

#[tokio::test]
async fn a_silent_node_beside_one_that_refuses_is_not_dialled_again_in_the_wait() {
    let scene = scene_with(&[SEED_B]);
    let nodes = [address(7), address(8)];
    let contact = contacts_at(&scene, &[&nodes])[0];
    scene.mesh.silence(&nodes[1]);
    let full = || Err::<(), _>(IntroSendError::QueueFull);
    scene.mesh.answer_intros([full(), full(), full()]);
    let messenger = scene.messenger();

    open_with_a_forced_rotation(&scene, &messenger).await;
    assert_eq!(dials(&scene, &nodes[1..]), [1]);
    tick(&scene, &messenger).await;
    fan_out(&scene, &messenger).await;

    assert_eq!(scene.mesh.intro_attempts(), 3, "the other one is asked");
    assert_eq!(dials(&scene, &nodes[1..]), [1]);
    assert_eq!(told(&scene, contact), 0);
}

/// A refused device costs a ticket each time, and a run goes on every 10 s
/// while nodes are silent.
#[tokio::test]
async fn a_run_that_goes_on_asks_no_refused_device_again_before_the_wait() {
    let scene = scene_with(&[SEED_B, SEED_C]);
    let nodes = [address(7), address(8)];
    let contacts = contacts_at(&scene, &nodes.each_ref().map(std::slice::from_ref));
    scene.mesh.silence(&nodes[1]);
    let no_ticket = Err::<(), _>(IntroSendError::TicketRefused);
    scene.mesh.answer_intros([no_ticket]);
    let messenger = scene.messenger();

    open_with_a_forced_rotation(&scene, &messenger).await;
    assert_eq!(dials(&scene, &nodes[1..]), [1]);
    tick(&scene, &messenger).await;

    assert_eq!(scene.mesh.intro_attempts(), 1);
    scene.advance(Duration::from_mins(1));
    run_on(&scene, &messenger).await;
    assert_eq!(told(&scene, contacts[0]), 1);
}

#[tokio::test]
async fn a_new_grant_is_told_from_the_first_account_on() {
    let scene = scene_with(&[SEED_B, SEED_C]);
    let nodes = [address(7), address(8)];
    let contacts = contacts_at(&scene, &nodes.each_ref().map(std::slice::from_ref));
    scene.mesh.silence(&nodes[1]);
    let messenger = scene.messenger();
    open_with_a_forced_rotation(&scene, &messenger).await;
    assert_eq!(told(&scene, contacts[0]), 1);

    let rotated = scene
        .profile
        .rotate(&scene.mailbox(), &scene.clock)
        .unwrap();
    scene.profile.mark_at(&rotated, OWN_NODE).unwrap();
    fan_out(&scene, &messenger).await;

    assert_eq!(told(&scene, contacts[0]), 2);
    assert_eq!(dials(&scene, &nodes[1..]), [1], "the node is still silent");
}

/// What of a run is on its way.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Moment {
    /// The records of an account.
    Lookup,
    /// A message.
    Send,
}

/// The nodes of the mesh, and something the program does through another handle
/// of the profile while the first lookup or message is on its way.
struct DuringTheFirst {
    moment: Moment,
    mesh: Mesh,
    act: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl DuringTheFirst {
    fn new(moment: Moment, scene: &Scene, act: impl FnOnce() + Send + 'static) -> Self {
        Self {
            moment,
            mesh: scene.mesh.clone(),
            act: Mutex::new(Some(Box::new(act))),
        }
    }

    fn reach(&self, moment: Moment) {
        if moment != self.moment {
            return;
        }
        if let Some(act) = self.act.lock().unwrap().take() {
            act();
        }
    }
}

impl NodeConnector for DuringTheFirst {
    type Own = MeshOwn<Event>;
    type Outbound = MeshOutbound<Event>;

    fn connect_own(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Own, TransportError>> + Send {
        self.mesh.connect_own(address)
    }

    fn connect_outbound(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Outbound, TransportError>> + Send {
        self.reach(Moment::Send);
        self.mesh.connect_outbound(address)
    }
}

impl DirectoryConnector for DuringTheFirst {
    type Node = MeshDirectory<Event>;

    fn connect_directory(
        &self,
        address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + Send {
        self.reach(Moment::Lookup);
        self.mesh.connect_directory(address)
    }
}

/// The message on its way carries the grant of version 1, which the device
/// that reads it can no longer write with.
#[tokio::test]
async fn a_rotation_during_a_run_leaves_the_device_pending() {
    let scene = scene_with(&[SEED_B]);
    let contact = &scene.correspondents[0];
    crate::profile::test_mailboxes::register_at_the_test_node(&scene.profile, &scene.network);
    scene.profile.plant_fanout(contact.id().as_bytes()).unwrap();
    let (other_handle, mailbox_network) = (scene.second_handle(), network(&scene));
    let connector = DuringTheFirst::new(Moment::Send, &scene, move || {
        let mailbox = other_handle.load(&mailbox_network).unwrap().unwrap();
        let rotated = other_handle.rotate(&mailbox, &SystemClock).unwrap();
        other_handle.mark_at(&rotated, OWN_NODE).unwrap();
    });
    let messenger =
        Messenger::new(connector, &scene.profile, Arc::new(scene.clock.clone())).unwrap();

    let during = fan_out(&scene, &messenger).await;

    assert_eq!(scene.mailbox().registration_version(), 2);
    assert_eq!(
        told(&scene, contact),
        1,
        "the message of version 1 went out"
    );
    assert_eq!((during.completed(), during.pending()), (0, 1));
    assert!(armed(&scene).contains(contact.id().as_bytes()));

    let after = fan_out(&scene, &messenger).await;

    assert_eq!(told(&scene, contact), 2);
    assert_eq!(after.sent(), 1);
    assert!(!armed(&scene).contains(contact.id().as_bytes()));
}

#[tokio::test]
async fn a_contact_deleted_during_a_run_is_not_asked_about_and_does_not_come_back() {
    let scene = scene_with(&[SEED_B, SEED_C]);
    let contacts = contacts_at(&scene, &[&[address(7)], &[address(8)]]);
    crate::profile::test_mailboxes::register_at_the_test_node(&scene.profile, &scene.network);
    for contact in &contacts {
        scene.profile.plant_fanout(contact.id().as_bytes()).unwrap();
    }
    let (other_handle, deleted) = (scene.second_handle(), contacts[1].id());
    let connector = DuringTheFirst::new(Moment::Send, &scene, move || {
        other_handle.delete_contact(&deleted).unwrap();
    });
    let messenger =
        Messenger::new(connector, &scene.profile, Arc::new(scene.clock.clone())).unwrap();

    let run = fan_out(&scene, &messenger).await;

    assert_eq!(told(&scene, contacts[0]), 1);
    assert_eq!(scene.mesh.asks_about(*deleted.as_bytes()), 0);
    let held = scene.profile.contact_crypto(&deleted).unwrap();
    assert!(held.is_none());
    assert_eq!((run.completed(), run.pending()), (1, 0));
}

/// The node of the contact decides how long its answer takes.
#[tokio::test]
async fn a_contact_deleted_while_its_own_list_is_fetched_stays_deleted_and_the_next_one_is_told() {
    let scene = scene_with(&[SEED_B, SEED_C]);
    let contacts = contacts_at(&scene, &[&[address(7)], &[address(8)]]);
    crate::profile::test_mailboxes::register_at_the_test_node(&scene.profile, &scene.network);
    for contact in &contacts {
        scene.profile.plant_fanout(contact.id().as_bytes()).unwrap();
    }
    let (other_handle, deleted) = (scene.second_handle(), contacts[0].id());
    let connector = DuringTheFirst::new(Moment::Lookup, &scene, move || {
        other_handle.delete_contact(&deleted).unwrap();
    });
    let messenger =
        Messenger::new(connector, &scene.profile, Arc::new(scene.clock.clone())).unwrap();

    let run = messenger
        .fan_out_grants(&network(&scene), &two_node_roles())
        .await;

    assert!(
        scene.mesh.asks_about(*deleted.as_bytes()) > 0,
        "its list was asked for"
    );
    let held = scene.profile.contact_crypto(&deleted).unwrap();
    assert!(held.is_none(), "no contact");
    assert!(!scene.profile.is_correspondent_crypto(&deleted).unwrap());
    assert_eq!(told(&scene, contacts[0]), 0);
    assert_eq!(told(&scene, contacts[1]), 1);
    let run = run.unwrap();
    assert_eq!((run.completed(), run.pending()), (1, 0));
}

/// The copies of the queue carry the grant of the time they were sealed, and
/// the last one received holds: the new grant goes after them.
#[tokio::test]
async fn an_account_with_unsent_copies_is_told_after_its_queue_is_empty() {
    let scene = scene_with(&[SEED_B, SEED_C]);
    let (waiting, other) = (&scene.correspondents[0], &scene.correspondents[1]);
    let held = scene
        .profile
        .contact_crypto(&waiting.id())
        .unwrap()
        .unwrap();
    let device: RemoteDevice = held.active_holders().remove(0);
    let copy = QueueCopy::fresh(CopyRoute::Mailbox {
        network: scene.network.as_bytes().to_vec(),
    });
    let now = scene.profile.outbox_now().unwrap();
    scene
        .profile
        .queue_copy_for_tests(&device, &copy, &[7; 100], now)
        .unwrap();
    let messenger = scene.messenger();

    open_with_a_forced_rotation(&scene, &messenger).await;

    assert_eq!((told(&scene, waiting), told(&scene, other)), (0, 1));
    assert_eq!(armed(&scene), sorted(&[waiting.id()]));

    scene
        .profile
        .drop_queued_for_address(
            &SessionRecordAddress::of(&device).unwrap(),
            DropReason::Revoked,
        )
        .unwrap();
    fan_out(&scene, &messenger).await;

    assert_eq!((told(&scene, waiting), told(&scene, other)), (1, 1));
    assert_eq!(armed(&scene), Vec::<[u8; 32]>::new());
}

#[tokio::test]
async fn a_run_that_got_no_ticket_goes_on_from_the_tick_after_60_seconds() {
    let scene = scene_with(&[SEED_B]);
    let messenger = scene.messenger();
    let no_ticket = || Err::<(), _>(IntroSendError::TicketRefused);
    scene.mesh.answer_intros([no_ticket(), no_ticket()]);
    open_with_a_forced_rotation(&scene, &messenger).await;
    assert_eq!(scene.mesh.intro_attempts(), 1);
    let connections = scene.mesh.connections();

    // The wait of 60 s after the first refusal and of 120 s after the second.
    for (ticks, attempts) in [(6, 2), (12, 3)] {
        for _tick in 1..ticks {
            scene.advance(TICK);
            run_on(&scene, &messenger).await;
        }
        assert_eq!(scene.mesh.intro_attempts(), attempts - 1, "too early");
        scene.advance(TICK);
        run_on(&scene, &messenger).await;
        assert_eq!(scene.mesh.intro_attempts(), attempts);
    }
    assert!(scene.mesh.connections() > connections);
    assert_eq!(told(&scene, &scene.correspondents[0]), 1);
    assert_eq!(armed(&scene), Vec::<[u8; 32]>::new());

    let settled = scene.mesh.connections();
    scene.advance(Duration::from_hours(1));
    run_on(&scene, &messenger).await;
    assert_eq!(scene.mesh.connections(), settled, "nobody is left to tell");
}

#[tokio::test]
async fn the_other_devices_of_the_account_get_the_grant_of_a_forced_rotation() {
    let mut scene = scene_with(&[]);
    let sibling = scene.list_a_reachable_sibling();
    let own = *own_account(&scene).as_bytes();
    let refused = Err::<(), _>(IntroSendError::QueueFull);
    scene.mesh.answer_intros([refused]);
    let messenger = scene.messenger();

    open_with_a_forced_rotation(&scene, &messenger).await;

    assert_eq!(scene.mesh.intro_blob_for(own, sibling.id), None);
    assert_eq!(
        armed(&scene),
        vec![own],
        "a refused message leaves it pending"
    );

    let again = fan_out(&scene, &messenger).await;

    assert_eq!((again.sent(), again.completed()), (1, 1));
    assert_eq!(armed(&scene), Vec::<[u8; 32]>::new());
    let blob = scene.mesh.intro_blob_for(own, sibling.id).unwrap();
    let batch = sibling.opens(&scene.clock, &blob).take_own_grant_batch();
    let entries = batch.map(OwnGrantBatch::into_entries).unwrap_or_default();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].grant().registration_version(), 2);
    let accepted = scene.accepted_registration();
    assert!(entries[0].grant().check_registration(&accepted).is_ok());
}

#[tokio::test]
async fn only_the_device_that_was_refused_gets_the_grant_again() {
    let mut scene = scene_with(&[]);
    let siblings = [
        scene.list_a_reachable_sibling(),
        scene.list_a_reachable_sibling(),
    ];
    let own = *own_account(&scene).as_bytes();
    let to = |sibling: usize| (own, siblings[sibling].id);
    scene
        .mesh
        .answer_intros([Ok(()), Err(IntroSendError::QueueFull)]);
    let messenger = scene.messenger();

    open_with_a_forced_rotation(&scene, &messenger).await;
    assert_eq!(scene.mesh.intro_recipients(), vec![to(0)]);
    assert_eq!(armed(&scene), vec![own]);
    let again = fan_out(&scene, &messenger).await;

    assert_eq!((again.sent(), again.completed()), (1, 1));
    assert_eq!(scene.mesh.intro_recipients(), vec![to(0), to(1)]);
    assert_eq!(armed(&scene), Vec::<[u8; 32]>::new());
}

#[tokio::test]
async fn a_node_that_stops_answering_ends_the_run_before_the_next_of_the_other_devices() {
    let mut scene = scene_with(&[]);
    let _siblings = [
        scene.list_a_reachable_sibling(),
        scene.list_a_reachable_sibling(),
    ];
    let timed_out = IntroSendError::Transport(TransportError::TimedOut);
    scene.mesh.answer_intros([Err::<(), _>(timed_out)]);
    let messenger = scene.messenger();

    open_with_a_forced_rotation(&scene, &messenger).await;
    tick(&scene, &messenger).await;
    assert_eq!(scene.mesh.intro_attempts(), 1);
    scene.advance(Duration::from_mins(1));
    run_on(&scene, &messenger).await;

    assert_eq!(scene.mesh.intro_recipients().len(), 2);
    assert_eq!(armed(&scene), Vec::<[u8; 32]>::new());
}

/// Whether the node gives no answer or a refusal, the device it happened for
/// stays pending; only the first ends the run.
#[tokio::test]
async fn only_a_silent_node_for_the_bundle_of_one_device_holds_back_the_next_one() {
    for (answer, reached) in [(FetchAnswer::Silence, 0), (FetchAnswer::NotFound, 1)] {
        let mut scene = scene_with(&[]);
        let first = scene.list_a_reachable_sibling();
        let second = scene.list_a_reachable_sibling();
        let own = *own_account(&scene).as_bytes();
        scene
            .mesh
            .answer_fetch(own, Fetch::Bundle(first.id), answer);
        let messenger = scene.messenger();

        open_with_a_forced_rotation(&scene, &messenger).await;

        let expected = vec![(own, second.id); reached];
        assert_eq!(scene.mesh.intro_recipients(), expected);
        assert_eq!(scene.mesh.bundle_fetches_of(own, second.id), reached);
        assert_eq!(armed(&scene), vec![own]);
    }
}

#[tokio::test]
async fn a_node_that_refuses_the_message_of_one_device_takes_the_one_of_the_next_in_the_same_run() {
    let mut scene = scene_with(&[]);
    let _first = scene.list_a_reachable_sibling();
    let second = scene.list_a_reachable_sibling();
    let own = *own_account(&scene).as_bytes();
    let refused = IntroSendError::Transport(TransportError::Rejected(ErrorCode::Denied));
    scene.mesh.answer_intros([Err::<(), _>(refused)]);
    let messenger = scene.messenger();

    open_with_a_forced_rotation(&scene, &messenger).await;

    assert_eq!(scene.mesh.intro_recipients(), vec![(own, second.id)]);
    assert_eq!(armed(&scene), vec![own]);
}

/// The own list is asked for before any message to the other devices.
#[tokio::test]
async fn only_a_silent_node_for_the_own_list_holds_back_the_contact_after_the_own_account() {
    for (answer, reached) in [(FetchAnswer::Silence, 0), (FetchAnswer::NotFound, 1)] {
        let mut scene = scene_with(&[SEED_B, SEED_C, SEED_D, mothers::provisioning_e()]);
        let _sibling = scene.list_a_reachable_sibling();
        crate::profile::test_mailboxes::register_at_the_test_node(&scene.profile, &scene.network);
        let own = *own_account(&scene).as_bytes();
        let mut contacts = scene.correspondents.iter();
        let after = contacts
            .find(|contact| *contact.id().as_bytes() > own)
            .expect("a contact whose record is kept after the one of the own account");
        scene.profile.plant_fanout(&own).unwrap();
        scene.profile.plant_fanout(after.id().as_bytes()).unwrap();
        scene.mesh.answer_fetch(own, Fetch::DeviceList, answer);
        let messenger = scene.messenger();

        let run = fan_out(&scene, &messenger).await;

        assert_eq!(told(&scene, after), reached);
        assert_eq!((run.completed(), run.pending()), (reached, 2 - reached));
    }
}

/// The record of the account waits for its other network; the devices already
/// told of this one get nothing more.
#[tokio::test]
async fn the_other_devices_are_told_once_while_another_network_is_left() {
    let mut scene = scene_with(&[]);
    let sibling = scene.list_a_reachable_sibling();
    crate::profile::test_mailboxes::add_own_mailbox(&scene.profile, b"private");
    let own = *own_account(&scene).as_bytes();
    let messenger = scene.messenger();

    open_with_a_forced_rotation(&scene, &messenger).await;

    let stored = scene.profile.pending_fanouts().unwrap().records.remove(0);
    assert!(stored.is_done(&sibling.key_hash(), &scene.network));
    let connections = scene.mesh.connections();
    let again = fan_out(&scene, &messenger).await;
    assert_eq!((again.completed(), again.pending()), (0, 1));
    assert_eq!(scene.mesh.connections(), connections, "no node is asked");
    assert_eq!(scene.mesh.intro_recipients(), vec![(own, sibling.id)]);
}

/// The run of a tick beside the open would send every message twice.
#[tokio::test]
async fn a_second_run_beside_one_in_progress_sends_nothing() {
    let scene = scene_with(&[SEED_B]);
    let messenger = scene.messenger();
    messenger
        .publish_inbox(&network(&scene), &roles_at(OWN_NODE))
        .await
        .unwrap();
    let contact = &scene.correspondents[0];
    scene.profile.plant_fanout(contact.id().as_bytes()).unwrap();
    scene
        .profile
        .plant_damaged_fanout(&[0xEE; 32], &[0xFF])
        .unwrap();
    let running = messenger.rotation.start_fan_out().unwrap();

    let beside = fan_out(&scene, &messenger).await;

    assert_eq!((beside.sent(), beside.pending()), (0, 2));
    assert_eq!(told(&scene, contact), 0);
    drop(running);
    fan_out(&scene, &messenger).await;
    assert_eq!(told(&scene, contact), 1);
    assert_eq!(scene.mesh.intro_addresses(), vec![NAMED_NODE]);
}
