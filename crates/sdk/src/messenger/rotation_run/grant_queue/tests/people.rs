// SPDX-License-Identifier: AGPL-3.0-only
//! The people of these tests. The rotating device is the scene of the
//! observation tests (`own_observation::tests::Scene`: account A of the test
//! mothers, a real profile, its own mailbox in `public` at version 1, its own
//! lists really signed, a wall clock the test moves); a correspondent is an
//! account with a real profile on its device 1, real signed records and a real
//! bundle with one-time prekeys that the nodes serve.

use crate::identifiers::NetworkId as SdkNetworkId;
use std::{cell::RefCell, future::Future, sync::Arc, time::Duration};

use pigeon_core::{
    account::Account,
    registration::{FIRST_VERSION, PublicationRoom, network_ids, test_support::first_batch},
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{RecordSigner, device_list::DeviceSet},
    mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey},
    registration_id::RegistrationId,
};
use pigeon_store::own_mailboxes::OwnMailbox;

use crate::test_network::network;
use crate::test_support::mesh::Mesh;
use crate::{
    error::{SdkError, TransportError},
    mailbox_vault::MailboxVault as _,
    messenger::{
        Messenger, RotationRunReport, RoundOutcome, RoundReport,
        rotation_run::{GrantQueue, RotationGrantMessage},
    },
    node_roles::NodeRoles,
    profile::{
        Profile,
        devices::own_observation::tests::{Scene, new_key},
        test_mailboxes::add_own_mailbox,
    },
    test_profile_net::address,
    test_support::signing,
};

const PASSWORD: &str = "rotation killer test password";

/// The network of the scene's first own mailbox.
pub(super) const PUBLIC: &[u8] = b"public";

/// Past every deadline the delay can draw (spec section 4.5.7, Q12: 48 h at
/// most).
const PAST_EVERY_DEADLINE: Duration = Duration::from_secs(48 * 3_600 + 1);

/// Two nodes: the own mailbox on one, every class N request on the other.
pub(super) fn roles() -> NodeRoles {
    NodeRoles::choose(&[address(1), address(2)]).unwrap()
}

/// How the rounds of a run ended, in the order of the report.
pub(super) fn outcomes(report: &Result<RotationRunReport, SdkError>) -> Vec<RoundOutcome> {
    report
        .as_ref()
        .expect("the run does not fail")
        .rounds()
        .iter()
        .map(RoundReport::outcome)
        .collect()
}

/// The public half of the write key of `mailbox`.
pub(super) fn write_key_of(mailbox: &OwnMailbox) -> MailboxWritePublicKey {
    MailboxWriteKey::public_key(mailbox.write_key()).unwrap()
}

/// One message the queue took, as it was handed over.
pub(super) struct Taken {
    pub(super) peer: AccountId,
}

/// A queue that takes every batch and keeps the messages.
#[derive(Default)]
pub(super) struct TakingQueue(RefCell<Vec<Taken>>);

impl TakingQueue {
    pub(super) fn taken(&self) -> Vec<Taken> {
        self.0.take()
    }
}

impl GrantQueue for TakingQueue {
    fn queue(
        &self,
        messages: &[RotationGrantMessage],
    ) -> impl Future<Output = Result<(), SdkError>> {
        self.0
            .borrow_mut()
            .extend(messages.iter().map(|message| Taken { peer: message.peer }));
        std::future::ready(Ok(()))
    }
}

/// A queue no node answers for.
pub(super) struct RefusingQueue;

impl GrantQueue for RefusingQueue {
    fn queue(
        &self,
        _messages: &[RotationGrantMessage],
    ) -> impl Future<Output = Result<(), SdkError>> {
        std::future::ready(Err(SdkError::Transport(TransportError::TimedOut)))
    }
}

/// The rotating device, the nodes it talks to and the state of its own list.
pub(super) struct Rotating {
    pub(super) scene: Scene,
    pub(super) nodes: Mesh,
    devices: DeviceSet,
    version: u64,
    /// The signed bytes of the last own list: a second signature at one
    /// version is other bytes, a fork.
    last_list: Vec<u8>,
    next_device_id: u8,
}

impl Rotating {
    /// The device after account creation: its first own list lists it alone.
    pub(super) fn new() -> Self {
        let scene = Scene::new();
        scene.baseline();
        let devices = scene.first_devices();
        let last_list = scene.list(1, &devices);
        Self {
            scene,
            nodes: Mesh::default(),
            devices,
            version: 1,
            last_list,
            next_device_id: 2,
        }
    }

    /// A second own mailbox, in the network `name`, at version 1.
    pub(super) fn add_mailbox(&self, name: &[u8]) {
        add_own_mailbox(&self.scene.profile, name);
    }

    /// A sibling is listed and then revoked, both seen by this device: every
    /// own mailbox gets a round with a deadline.
    pub(super) fn revoke_a_sibling(&mut self) {
        let sibling = new_key();
        let device_id = DeviceId::new(self.next_device_id).unwrap();
        self.next_device_id += 1;
        self.devices.add(device_id, sibling).unwrap();
        self.observe_next_list();
        self.devices.revoke(&sibling).unwrap();
        self.observe_next_list();
    }

    fn observe_next_list(&mut self) {
        self.version += 1;
        self.last_list = self.scene.list(self.version, &self.devices);
        self.scene.receive(&self.last_list).unwrap();
    }

    /// The wall clock moves past every deadline the delay can draw.
    pub(super) fn pass_every_deadline(&self) {
        self.scene.clock.advance(PAST_EVERY_DEADLINE);
    }

    pub(super) fn messenger(&self) -> Messenger<'_, Mesh> {
        let clock: Arc<dyn Clock> = Arc::new(self.scene.clock.clone());
        Messenger::new(self.nodes.clone(), &self.scene.profile, clock).unwrap()
    }

    /// One run of the rotation of the mailbox in `public` into `queue`.
    pub(super) async fn run_into(
        &self,
        queue: &impl GrantQueue,
    ) -> Result<RotationRunReport, SdkError> {
        self.run_in_into(PUBLIC, queue).await
    }

    /// One run of the rotation of the mailbox in the network `name` into
    /// `queue`, over the nodes of `roles` as nodes of that network.
    pub(super) async fn run_in_into(
        &self,
        name: &[u8],
        queue: &impl GrantQueue,
    ) -> Result<RotationRunReport, SdkError> {
        self.messenger()
            .run_due_rotations(&SdkNetworkId::from_proto(network(name)), &roles(), queue)
            .await
    }

    /// One run of the mailbox in `public` into a queue that takes everything.
    pub(super) async fn run(&self) -> Result<RotationRunReport, SdkError> {
        self.run_into(&TakingQueue::default()).await
    }

    /// One run of the mailbox in the network `name` into a queue that takes
    /// everything.
    pub(super) async fn run_in(&self, name: &[u8]) -> Result<RotationRunReport, SdkError> {
        self.run_in_into(name, &TakingQueue::default()).await
    }

    /// The own mailbox in the network `name`, as stored.
    pub(super) fn mailbox(&self, name: &[u8]) -> OwnMailbox {
        self.scene
            .profile
            .load(&SdkNetworkId::from_proto(network(name)))
            .unwrap()
            .unwrap()
    }

    /// The link of each due round to the version its rotation reached.
    pub(super) fn links(&self) -> Vec<Option<u64>> {
        self.scene
            .profile
            .due_rotation_rounds()
            .unwrap()
            .iter()
            .map(pigeon_core::rotation::rounds::DueRound::rotated_version)
            .collect()
    }

    /// The account of this device.
    pub(super) fn account_id(&self) -> AccountId {
        self.scene.account_id()
    }

    /// The signed list this device observed last, as a node serves it.
    pub(super) fn current_list(&self) -> Vec<u8> {
        self.last_list.clone()
    }

    /// A list one version above the last that revokes this device's own key:
    /// what a node could serve about it (it is never observed here).
    pub(super) fn list_revoking_this_device(&self) -> Vec<u8> {
        let mut devices = self.devices.clone();
        devices
            .add(DeviceId::new(self.next_device_id).unwrap(), new_key())
            .unwrap();
        devices.revoke(&self.scene.own_key()).unwrap();
        self.scene.list(self.version + 1, &devices)
    }

    /// `correspondent` is an accepted correspondent of this device, whose
    /// contact holds its first list.
    pub(super) fn befriend(&self, correspondent: &Correspondent) {
        self.scene
            .profile
            .add_contact_from_answers(
                &correspondent.id(),
                &[(&correspondent.identity_doc, &correspondent.device_list)],
            )
            .unwrap();
    }
}

/// An account with a real profile on its device 1 and a list of devices.
pub(super) struct Correspondent {
    _directory: tempfile::TempDir,
    pub(super) profile: Profile,
    pub(super) account: Account,
    keys: Vec<(DeviceId, DeviceAuthPublicKey)>,
    pub(super) identity_doc: Vec<u8>,
    pub(super) device_list: Vec<u8>,
}

impl Correspondent {
    /// The account of `seed` with `device_count` devices, each with a bundle
    /// and three one-time prekeys at the nodes of `rotating`, listing `public`,
    /// signed on the clock of `rotating`; the profile is on device 1, the only
    /// one that can open a blob.
    pub(super) fn new(rotating: &Rotating, seed: &'static [u8; 64], device_count: u8) -> Self {
        let nodes = &rotating.nodes;
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::open_or_create(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            seed,
        )
        .unwrap();
        let first = profile.account(seed).unwrap();
        let id = first.account_id().unwrap();
        let mut devices = DeviceSet::new();
        let mut keys = Vec::new();
        let mut first_records = None;
        for number in 1..=device_count {
            let other = (number > 1).then(|| {
                Account::for_device(
                    crate::test_support::seed::from_provisioning(seed).unwrap(),
                    DeviceId::new(number).unwrap(),
                    RegistrationId::generate(),
                )
            });
            let account = other.as_ref().unwrap_or(&first);
            let generated;
            let key: &DeviceAuthKey = if number == 1 {
                profile.device_key_for_test()
            } else {
                generated = DeviceAuthKey::generate_for_tests().unwrap();
                &generated
            };
            let mut records = signing::first_records(
                account,
                key,
                network_ids(&[PUBLIC.to_vec()]).unwrap(),
                &rotating.scene.clock,
            )
            .unwrap();
            let batch = first_batch(
                &account.batch_signer(key).unwrap(),
                &mut records.private_prekeys,
                b"mesh node",
                FIRST_VERSION,
                PublicationRoom::check(0, 3).unwrap(),
            )
            .unwrap();
            let device_id = DeviceId::new(number).unwrap();
            let listed = key.public_key().unwrap();
            devices.add(device_id, listed).unwrap();
            keys.push((device_id, listed));
            nodes.serve_bundle(
                *id.as_bytes(),
                number,
                records.device_bundle.clone(),
                batch.one_time_prekeys.clone(),
            );
            if number == 1 {
                profile
                    .keep_private_prekeys(&records.private_prekeys)
                    .unwrap();
                first_records = Some(records);
            }
        }
        let first_records = first_records.expect("device 1");
        let signer_keys = (first.identity().unwrap(), first.identity_pq().unwrap());
        let list = signing::device_list(
            &RecordSigner::new(&signer_keys.0, &signer_keys.1).unwrap(),
            FIRST_VERSION,
            &devices,
        )
        .unwrap();
        profile
            .keep_published_records(&id, &first_records.identity_doc, &list)
            .unwrap();
        nodes.serve_records(
            *id.as_bytes(),
            first_records.identity_doc.clone(),
            list.clone(),
        );
        Self {
            _directory: directory,
            profile,
            account: first,
            keys,
            identity_doc: first_records.identity_doc,
            device_list: list,
        }
    }

    pub(super) fn id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// The key of device `device_id`.
    pub(super) fn key(&self, device_id: u8) -> DeviceAuthPublicKey {
        self.keys
            .iter()
            .find(|(id, _)| id.get() == device_id)
            .map(|(_, key)| *key)
            .expect("a device of the list")
    }

    /// This account accepted `rotating` as a correspondent, holds its records
    /// as they stand now and has a mailbox in `public` (a grant is kept only
    /// for a network this device has a mailbox in, row G2).
    pub(super) fn accept(&self, rotating: &Rotating) {
        self.profile
            .create(
                &SdkNetworkId::from_proto(network(PUBLIC)),
                &rotating.scene.clock,
            )
            .unwrap();
        let account = rotating.account_id();
        self.profile
            .accept_contact_crypto(
                &account,
                &rotating.scene.identity_doc(),
                &rotating.current_list(),
            )
            .unwrap();
        self.profile.add_correspondent_crypto(&account).unwrap();
    }
}
