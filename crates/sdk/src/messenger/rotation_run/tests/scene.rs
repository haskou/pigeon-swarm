// SPDX-License-Identifier: AGPL-3.0-only
//! The people of the rotation tests: the own device with a real profile, a wall
//! clock the test moves by hand, an own mailbox and own lists really signed,
//! and correspondents with real profiles, real keys, real signed records and
//! real bundles. Argon2id runs at the test cost, as for every sdk unit test.

use crate::identifiers::{DeviceId as SdkDeviceId, NetworkId as SdkNetworkId};
use std::{path::PathBuf, sync::Arc, time::Duration};

use pigeon_core::{
    account::Account,
    inbox::OpenOutcome,
    registration::{FIRST_VERSION, PublicationRoom, network_ids, test_support::first_batch},
    rotation::rounds::DueRound,
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{RecordSigner, device_list::DeviceSet},
    mailbox_registration::MailboxRegistration,
    mothers,
    registration_id::RegistrationId,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::RecordKind;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_mailboxes::OwnMailbox;

use super::{
    mesh::Mesh,
    queue::{Queue, Run},
};
use crate::{
    error::SdkError,
    identity::AccountCreation,
    mailbox_vault::MailboxVault as _,
    messenger::{Messenger, RotationGrantDelivery, RotationRunReport},
    new_device_draft::ProfileEnvironment,
    node_roles::NodeRoles,
    profile::Profile,
    test_support::signing,
};

const PASSWORD: &str = "rotation test password";

/// The time every scene starts at, in Unix seconds: a day in 2027.
pub(super) const NOW_SECONDS: u64 = 1_800_000_000;

/// The class U node of the roles of a test, and its class N node: canonical node addresses (the
/// grants of a round name the first one).
pub(super) const OWN_NODE: &str = crate::test_profile_net::ADDRESS_ONE;
pub(super) const NAMED_NODE: &str = crate::test_profile_net::ADDRESS_TWO;

/// Two nodes: the own mailbox on one, every class N request on the other.
pub(super) fn two_node_roles() -> NodeRoles {
    NodeRoles::choose(&[OWN_NODE.to_owned(), NAMED_NODE.to_owned()]).unwrap()
}

/// One node that takes both classes.
pub(super) fn one_node_roles() -> NodeRoles {
    NodeRoles::choose(&[NAMED_NODE.to_owned()]).unwrap()
}

/// An account with a real profile on its first device and a list of devices.
pub(super) struct Correspondent {
    _directory: tempfile::TempDir,
    pub(super) profile: Profile,
    pub(super) account: Account,
    /// The active devices of the first list, ascending by id.
    pub(super) devices: Vec<(DeviceId, DeviceAuthPublicKey)>,
    pub(super) identity_doc: Vec<u8>,
    pub(super) device_list: Vec<u8>,
}

impl Correspondent {
    pub(super) fn id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// The key of device `device_id`.
    pub(super) fn key(&self, device_id: u8) -> DeviceAuthPublicKey {
        self.devices
            .iter()
            .find(|(id, _)| id.get() == device_id)
            .map(|(_, key)| *key)
            .expect("a device of the list")
    }

    /// The signed list at `version` that lists exactly the devices `ids`
    /// (numbers of the devices of the first list), all active.
    pub(super) fn list_of(&self, version: u64, ids: &[u8]) -> Vec<u8> {
        let mut devices = DeviceSet::new();
        for (id, key) in self
            .devices
            .iter()
            .filter(|(id, _)| ids.contains(&id.get()))
        {
            devices.add(*id, *key).unwrap();
        }
        let signer_keys = (
            self.account.identity().unwrap(),
            self.account.identity_pq().unwrap(),
        );
        let signer = RecordSigner::new(&signer_keys.0, &signer_keys.1).unwrap();
        signing::device_list(&signer, version, &devices).unwrap()
    }

    /// The signed list at `version` that revokes device `device_id` of the
    /// first list and keeps the others.
    pub(super) fn list_revoking(&self, version: u64, device_id: u8) -> Vec<u8> {
        let mut devices = DeviceSet::new();
        for (id, key) in &self.devices {
            devices.add(*id, *key).unwrap();
        }
        devices.revoke(&self.key(device_id)).unwrap();
        let signer_keys = (
            self.account.identity().unwrap(),
            self.account.identity_pq().unwrap(),
        );
        let signer = RecordSigner::new(&signer_keys.0, &signer_keys.1).unwrap();
        signing::device_list(&signer, version, &devices).unwrap()
    }
}

/// A sibling of the own device that can be reached: a real device of the own
/// account with its own profile.
pub(super) struct Sibling {
    _directory: tempfile::TempDir,
    profile: Profile,
    account: Account,
    pub(super) id: u8,
}

impl Sibling {
    /// The hash of its device key, as a record names it.
    pub(super) fn key_hash(&self) -> [u8; 32] {
        self.profile
            .signer()
            .public_key()
            .unwrap()
            .device_address_hash()
    }

    /// What the sibling reads in the intro blob `blob`, as the first message of
    /// a session on its own (spent) prekeys.
    pub(super) fn opens(&self, clock: &ManualClock, blob: &[u8]) -> OpenOutcome {
        let clock: Arc<dyn Clock> = Arc::new(clock.clone());
        self.profile
            .open_first_message_on_a_copy(&self.account, blob, &clock)
    }
}

/// The own device, its network, its own list and its correspondents.
pub(super) struct Scene {
    _directory: tempfile::TempDir,
    path: PathBuf,
    pub(super) network: NetworkId,
    pub(super) mesh: Mesh,
    pub(super) clock: ManualClock,
    pub(super) profile: Profile,
    pub(super) seed: &'static [u8; 64],
    pub(super) account: Account,
    pub(super) correspondents: Vec<Correspondent>,
    own_devices: DeviceSet,
    own_version: u64,
    next_device_id: u8,
}

fn open(path: &std::path::Path, seed: &[u8; 64], clock: &ManualClock) -> Profile {
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    Profile::open_or_create_in(path, PASSWORD.as_bytes(), seed, &environment).unwrap()
}

impl Scene {
    /// The own device (the account of mother A) with an own mailbox in the
    /// network `name`, one own list listing it alone, and one accepted
    /// correspondent per `(seed, device count)`: a contact held with its first
    /// list and a node that serves its records and bundles.
    pub(super) fn new(name: &[u8], correspondents: &[(&'static [u8; 64], u8)]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let seed = mothers::provisioning_a();
        let clock = ManualClock::at_unix_secs(NOW_SECONDS);
        let profile = open(&path, seed, &clock);
        let account = profile.account(seed).unwrap();
        let network = NetworkId::new(name.to_vec()).unwrap();
        let records = signing::first_records(
            &account,
            profile.device_key_for_test(),
            network_ids(&[name.to_vec()]).unwrap(),
            &clock,
        )
        .unwrap();
        profile
            .keep_created_records(
                &account.account_id().unwrap(),
                &records.identity_doc,
                &records.device_list,
                &AccountCreation::for_tests(),
            )
            .unwrap();
        profile
            .create(&SdkNetworkId::from_proto(network.clone()), &clock)
            .unwrap();
        let mut own_devices = DeviceSet::new();
        own_devices
            .add(
                profile.device_id().to_crypto(),
                profile.signer().public_key().unwrap(),
            )
            .unwrap();
        let mut scene = Self {
            _directory: directory,
            path,
            network,
            mesh: Mesh::default(),
            clock,
            profile,
            seed,
            account,
            correspondents: Vec::new(),
            own_devices,
            own_version: FIRST_VERSION,
            next_device_id: 2,
        };
        for (seed, devices) in correspondents {
            let correspondent = scene.correspondent(seed, *devices, &[name.to_vec()]);
            scene.befriend(&correspondent);
            scene.correspondents.push(correspondent);
        }
        scene
    }

    /// An account of `seed` with `device_count` devices, each with a bundle and
    /// three one-time prekeys at the node, listing `networks`; the profile is
    /// on device 1, which is the only one that can open a blob.
    pub(super) fn correspondent(
        &self,
        seed: &'static [u8; 64],
        device_count: u8,
        networks: &[Vec<u8>],
    ) -> Correspondent {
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
        let mut keyed = Vec::new();
        let mut first_records = None;
        let mut generated;
        for number in 1..=device_count {
            let other_device = (number > 1).then(|| {
                Account::for_device(
                    crate::test_support::seed::from_provisioning(seed).unwrap(),
                    DeviceId::new(number).unwrap(),
                    RegistrationId::generate(),
                )
            });
            let account = other_device.as_ref().unwrap_or(&first);
            let key: &DeviceAuthKey = if number == 1 {
                profile.device_key_for_test()
            } else {
                generated = DeviceAuthKey::generate_for_tests().unwrap();
                &generated
            };
            let mut records =
                signing::first_records(account, key, network_ids(networks).unwrap(), &self.clock)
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
            let listed_key = key.public_key().unwrap();
            devices.add(device_id, listed_key).unwrap();
            keyed.push((device_id, listed_key));
            self.mesh.serve_bundle(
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
        let identity = first.identity().unwrap();
        let identity_pq = first.identity_pq().unwrap();
        let list = signing::device_list(
            &RecordSigner::new(&identity, &identity_pq).unwrap(),
            FIRST_VERSION,
            &devices,
        )
        .unwrap();
        profile
            .keep_published_records(&id, &first_records.identity_doc, &list)
            .unwrap();
        self.mesh.serve_record(
            *id.as_bytes(),
            RecordKind::IdentityDoc,
            first_records.identity_doc.clone(),
        );
        self.mesh
            .serve_record(*id.as_bytes(), RecordKind::DeviceList, list.clone());
        Correspondent {
            _directory: directory,
            profile,
            account: first,
            devices: keyed,
            identity_doc: first_records.identity_doc,
            device_list: list,
        }
    }

    /// `correspondent` is an accepted correspondent of the own device, whose
    /// contact holds its first list, as an earlier open left it: no list counts as
    /// fetched in this open.
    pub(super) fn befriend(&self, correspondent: &Correspondent) {
        self.acquaint(correspondent);
        self.profile
            .add_correspondent_crypto(&correspondent.id())
            .unwrap();
    }

    /// `correspondent` is a contact of the own device that never became an
    /// accepted correspondent (a stranger whose first message was not answered).
    pub(super) fn acquaint(&self, correspondent: &Correspondent) {
        self.profile
            .accept_contact_crypto(
                &correspondent.id(),
                &correspondent.identity_doc,
                &correspondent.device_list,
            )
            .unwrap();
    }

    /// The own device signs and observes the next own list: `change` edits the
    /// devices, and the list is one version above the last.
    fn observe_next_own_list(&mut self, change: impl FnOnce(&mut DeviceSet)) {
        let list = self.sign_next_own_list(change);
        self.observe_own_list(&list);
    }

    /// The next own list, signed and not observed yet: `change` edits the
    /// devices, and the list is one version above the last.
    fn sign_next_own_list(&mut self, change: impl FnOnce(&mut DeviceSet)) -> Vec<u8> {
        change(&mut self.own_devices);
        self.own_version += 1;
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        signing::device_list(
            &RecordSigner::new(&identity, &identity_pq).unwrap(),
            self.own_version,
            &self.own_devices,
        )
        .unwrap()
    }

    /// The observation step takes `list` as a list received from a node. It
    /// borrows the scene shared, so a test calls it while a messenger is open.
    pub(super) fn observe_own_list(&self, list: &[u8]) {
        self.profile
            .observe_received_own_list(
                &self.account.account_id().unwrap(),
                self.account.keys().unwrap(),
                list,
            )
            .unwrap();
    }

    /// A sibling is listed and then revoked, both seen by the own device: the
    /// observation draws the pending mark with its deadline, between 1 h and
    /// 48 h after `NOW_SECONDS`. Returns the revoked key.
    pub(super) fn revoke_a_sibling(&mut self) -> DeviceAuthPublicKey {
        let sibling = pigeon_crypto::mothers::device_auth_public_key();
        let device_id = self.take_device_id();
        self.observe_next_own_list(|devices| {
            devices.add(device_id, sibling).unwrap();
        });
        self.observe_next_own_list(|devices| devices.revoke(&sibling).unwrap());
        sibling
    }

    /// The next device number of the own account that no list used yet.
    fn take_device_id(&mut self) -> DeviceId {
        let device_id = DeviceId::new(self.next_device_id).unwrap();
        self.next_device_id += 1;
        device_id
    }

    /// A sibling is listed and stays active, as seen by the own device, and the
    /// node serves the own records (the list of the sibling step). No node
    /// serves a bundle of it: the sibling cannot be reached.
    pub(super) fn list_an_active_sibling(&mut self) {
        let sibling = pigeon_crypto::mothers::device_auth_public_key();
        let device_id = self.take_device_id();
        self.list_sibling(device_id, sibling);
    }

    /// A sibling that can be reached: a real device of the own account with its
    /// own profile, keys, bundle and one-time prekeys, listed as active, with
    /// the bundle served by the node.
    pub(super) fn list_a_reachable_sibling(&mut self) -> Sibling {
        let device_id = self.take_device_id();
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::open_or_create_as_device_in(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            self.seed,
            SdkDeviceId::from_crypto(device_id),
            &ProfileEnvironment::for_open(),
        )
        .unwrap();
        let account = profile.account(self.seed).unwrap();
        let mut records = signing::first_records(
            &account,
            profile.device_key_for_test(),
            network_ids(&[self.network.as_bytes().to_vec()]).unwrap(),
            &self.clock,
        )
        .unwrap();
        let batch = first_batch(
            &account.batch_signer(profile.device_key_for_test()).unwrap(),
            &mut records.private_prekeys,
            b"mesh node",
            FIRST_VERSION,
            PublicationRoom::check(0, 3).unwrap(),
        )
        .unwrap();
        profile
            .keep_private_prekeys(&records.private_prekeys)
            .unwrap();
        self.mesh.serve_bundle(
            *self.account.account_id().unwrap().as_bytes(),
            device_id.get(),
            records.device_bundle,
            batch.one_time_prekeys,
        );
        self.list_sibling(device_id, profile.signer().public_key().unwrap());
        Sibling {
            _directory: directory,
            profile,
            account,
            id: device_id.get(),
        }
    }

    /// `sibling` is listed as active under `device_id` and the node serves the
    /// own records.
    fn list_sibling(&mut self, device_id: DeviceId, sibling: DeviceAuthPublicKey) {
        self.observe_next_own_list(|devices| {
            devices.add(device_id, sibling).unwrap();
        });
        let own = self.account.account_id().unwrap();
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        let list = signing::device_list(
            &RecordSigner::new(&identity, &identity_pq).unwrap(),
            self.own_version,
            &self.own_devices,
        )
        .unwrap();
        self.serve_own_records();
        self.mesh
            .serve_record(*own.as_bytes(), RecordKind::DeviceList, list);
    }

    /// The node serves the own records as this device published them.
    pub(super) fn serve_own_records(&self) {
        let own = self.account.account_id().unwrap();
        let published = self
            .profile
            .published_records_crypto(&own)
            .unwrap()
            .unwrap();
        let (doc, list) = published.records_to_hand_out().unwrap();
        for (kind, record) in [
            (RecordKind::IdentityDoc, doc),
            (RecordKind::DeviceList, list),
        ] {
            self.mesh
                .serve_record(*own.as_bytes(), kind, record.to_vec());
        }
    }

    /// The account removed this device: a list lists the own key as revoked
    /// (spec section 3.2.1 D15 and D16; ADR 0027 section 2.4).
    pub(super) fn remove_this_device(&mut self) {
        let list = self.sign_the_removal_of_this_device();
        self.observe_own_list(&list);
    }

    /// The list of [`Self::remove_this_device`], for a test that observes it
    /// later, while a messenger is open.
    pub(super) fn sign_the_removal_of_this_device(&mut self) -> Vec<u8> {
        let own_key = self.profile.signer().public_key().unwrap();
        self.sign_next_own_list(|devices| devices.revoke(&own_key).unwrap())
    }

    /// The own list grows to `count` active devices, so the records a first
    /// message carries no longer fit the 16 KiB frame.
    pub(super) fn grow_own_list(&mut self, count: u8) {
        for number in 2..=count {
            let key = pigeon_crypto::mothers::device_auth_public_key();
            self.own_devices
                .add(DeviceId::new(number).unwrap(), key)
                .unwrap();
        }
        let id = self.account.account_id().unwrap();
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        self.own_version += 1;
        let list = signing::device_list(&signer, self.own_version, &self.own_devices).unwrap();
        let doc = signer
            .identity_doc(
                self.own_version,
                network_ids(&[self.network.as_bytes().to_vec()]).unwrap(),
                None,
            )
            .unwrap();
        self.profile
            .keep_published_records(&id, &doc, &list)
            .unwrap();
    }

    /// Moves the wall clock of the profile forward.
    pub(super) fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    /// Opens the profile file again, the way the next app open does: nothing
    /// but the database file survives.
    pub(super) fn restart(&mut self) {
        let path = self.path.clone();
        let (seed, clock) = (self.seed, self.clock.clone());
        self.profile = Profile::sharing_the_file(|| open(&path, seed, &clock));
    }

    /// Another handle of the same profile file, beside the one of the scene.
    pub(super) fn second_handle(&self) -> Profile {
        Profile::sharing_the_file(|| open(&self.path, self.seed, &self.clock))
    }

    /// A messenger of the own device over the mesh, on the clock of the scene.
    pub(super) fn messenger(&self) -> Messenger<'_, Mesh> {
        let clock: Arc<dyn Clock> = Arc::new(self.clock.clone());
        Messenger::new(self.mesh.clone(), &self.profile, clock).unwrap()
    }

    /// One run of the rotation over `roles` into `queue`.
    pub(super) async fn run_with(
        &self,
        roles: &NodeRoles,
        queue: &Queue,
    ) -> Result<RotationRunReport, SdkError> {
        self.messenger()
            .run_due_rotations(
                &SdkNetworkId::from_proto(self.network.clone()),
                roles,
                queue,
            )
            .await
    }

    /// One run over two nodes into a fresh queue, which it returns with the
    /// report.
    pub(super) async fn run(&self) -> Run {
        let queue = Queue::default().logging_into(self.mesh.clone());
        let report = self.run_with(&two_node_roles(), &queue).await;
        Run { report, queue }
    }

    /// One run over two nodes that delivers through the product queue: the
    /// grant-only messages reach the intro queue of the mesh, sealed there.
    pub(super) async fn run_delivering(&self) -> Result<RotationRunReport, SdkError> {
        let roles = two_node_roles();
        let messenger = self.messenger();
        let queue = RotationGrantDelivery::new(&messenger, &roles);
        messenger
            .run_due_rotations(
                &SdkNetworkId::from_proto(self.network.clone()),
                &roles,
                &queue,
            )
            .await
    }

    /// The grant-only message the intro queue of the mesh holds for device 1 of
    /// correspondent `index`.
    pub(super) fn delivered_to(&self, index: usize) -> Vec<u8> {
        let peer = *self.correspondents[index].id().as_bytes();
        self.mesh
            .intro_blob_for(peer, 1)
            .expect("the grant-only message was delivered")
    }

    /// The own mailbox in the network, as stored.
    pub(super) fn mailbox(&self) -> OwnMailbox {
        self.profile
            .load(&SdkNetworkId::from_proto(self.network.clone()))
            .unwrap()
            .unwrap()
    }

    /// The registration the node at `address` last accepted for the own mailbox.
    pub(super) fn accepted_registration(&self) -> MailboxRegistration {
        self.mesh.registrations().last().expect("a registration").1
    }

    /// The rotated versions the due rounds name, by network (the link of a round
    /// to the version its run registered, `None` before the run registered one).
    pub(super) fn rotated_versions(&self) -> Vec<Option<u64>> {
        self.profile
            .due_rotation_rounds()
            .unwrap()
            .iter()
            .map(DueRound::rotated_version)
            .collect()
    }

    /// The rounds that are due now, by network.
    pub(super) fn due_rounds(&self) -> Vec<NetworkId> {
        self.profile
            .due_rotation_rounds()
            .unwrap()
            .iter()
            .map(|round| round.network().clone())
            .collect()
    }
}
