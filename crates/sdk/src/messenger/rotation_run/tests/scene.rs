// SPDX-License-Identifier: AGPL-3.0-only
//! The people of the rotation tests: the own device with a real profile, a wall
//! clock the test moves by hand, an own mailbox and own lists really signed,
//! and correspondents with real profiles, real keys, real signed records and
//! real bundles. Argon2id runs at the test cost, as for every sdk unit test.

use crate::identifiers::{
    DeviceAuthPublicKey as SdkDeviceAuthPublicKey, DeviceId as SdkDeviceId,
    NetworkId as SdkNetworkId,
};
use std::{path::PathBuf, sync::Arc, time::Duration};

use pigeon_core::{
    account::Account,
    inbox::OpenOutcome,
    registration::{FIRST_VERSION, network_ids},
    rotation::rounds::DueRound,
};
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    mailbox_registration::MailboxRegistration,
    mothers,
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::RecordKind;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_mailboxes::OwnMailbox;

use super::{Run, mesh::Mesh};
use crate::{
    identity::AccountCreation,
    linking::{GrantSender, test_support::received_write_grant},
    mailbox_vault::MailboxVault as _,
    messenger::Messenger,
    new_device_draft::ProfileEnvironment,
    node_roles::NodeRoles,
    profile::Profile,
    test_support::{correspondent::serve_device, signing},
};

pub(in crate::messenger) use crate::test_support::correspondent::{
    Correspondent, NAMED_NODE, OWN_NODE, one_node_roles, two_node_roles,
};

const PASSWORD: &str = "rotation test password";

/// The time every scene starts at, in Unix seconds: a day in 2027.
pub(in crate::messenger) const NOW_SECONDS: u64 = 1_800_000_000;

impl Correspondent {
    /// The signed list at `version` that lists exactly the devices `ids`
    /// (numbers of the devices of the first list), all active.
    pub(in crate::messenger) fn list_of(&self, version: u64, ids: &[u8]) -> Vec<u8> {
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
    pub(in crate::messenger) fn list_revoking(&self, version: u64, device_id: u8) -> Vec<u8> {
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
pub(in crate::messenger) struct Sibling {
    _directory: tempfile::TempDir,
    profile: Profile,
    account: Account,
    pub(in crate::messenger) id: u8,
}

impl Sibling {
    /// The hash of its device key, as a record names it.
    pub(in crate::messenger) fn key_hash(&self) -> [u8; 32] {
        self.profile
            .signer()
            .public_key()
            .unwrap()
            .device_address_hash()
    }

    /// What the sibling reads in the intro blob `blob`, as the first message of
    /// a session on its own (spent) prekeys.
    pub(in crate::messenger) fn opens(&self, clock: &ManualClock, blob: &[u8]) -> OpenOutcome {
        let clock: Arc<dyn Clock> = Arc::new(clock.clone());
        self.profile
            .open_first_message_on_a_copy(&self.account, blob, &clock)
    }
}

/// The own device, its network, its own list and its correspondents.
pub(in crate::messenger) struct Scene {
    _directory: tempfile::TempDir,
    path: PathBuf,
    pub(in crate::messenger) network: NetworkId,
    pub(in crate::messenger) mesh: Mesh,
    pub(in crate::messenger) clock: ManualClock,
    pub(in crate::messenger) profile: Profile,
    pub(in crate::messenger) seed: &'static [u8; 64],
    pub(in crate::messenger) account: Account,
    pub(in crate::messenger) correspondents: Vec<Correspondent>,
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
    /// list, a grant held of its device 1, and a node that serves its records and
    /// bundles.
    pub(in crate::messenger) fn new(
        name: &[u8],
        correspondents: &[(&'static [u8; 64], u8)],
    ) -> Self {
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
            scene.hold_a_grant_of(&correspondent);
            scene.correspondents.push(correspondent);
        }
        scene
    }

    /// An account of `seed` with `device_count` devices, each with a bundle and
    /// three one-time prekeys at the node, listing `networks`; the profile is
    /// on device 1, which is the only one that can open a blob.
    pub(in crate::messenger) fn correspondent(
        &self,
        seed: &'static [u8; 64],
        device_count: u8,
        networks: &[Vec<u8>],
    ) -> Correspondent {
        Correspondent::new(&self.mesh, &self.clock, seed, device_count, networks)
    }

    /// `correspondent` is an accepted correspondent of the own device, whose
    /// contact holds its first list, as an earlier open left it: no list counts as
    /// fetched in this open. It was only added: nothing shows that it may hold a grant of the own
    /// device.
    pub(in crate::messenger) fn befriend(&self, correspondent: &Correspondent) {
        self.acquaint(correspondent);
        self.profile
            .add_correspondent_crypto(&correspondent.id())
            .unwrap();
    }

    /// The own device holds a grant of device 1 of `correspondent`, as if that device had sent it:
    /// the two wrote to each other.
    pub(in crate::messenger) fn hold_a_grant_of(&self, correspondent: &Correspondent) {
        let key = correspondent.key(1);
        let sender = GrantSender::of_device(
            &correspondent.id(),
            &SdkDeviceAuthPublicKey::from_crypto(key),
        );
        let grant = received_write_grant(self.network.as_bytes());
        self.profile
            .store_linked_device_grants(&sender, &[grant], &key)
            .unwrap();
    }

    /// `correspondent` is a contact of the own device that never became an
    /// accepted correspondent (a stranger whose first message was not answered).
    pub(in crate::messenger) fn acquaint(&self, correspondent: &Correspondent) {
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
    pub(in crate::messenger) fn observe_own_list(&self, list: &[u8]) {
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
    pub(in crate::messenger) fn revoke_a_sibling(&mut self) -> DeviceAuthPublicKey {
        let (sibling, lists) = self.sign_a_revocation();
        for list in &lists {
            self.observe_own_list(list);
        }
        sibling
    }

    /// The two lists of [`Self::revoke_a_sibling`] and the key they revoke, for a test that
    /// observes them later, while a messenger is open.
    pub(in crate::messenger) fn sign_a_revocation(
        &mut self,
    ) -> (DeviceAuthPublicKey, [Vec<u8>; 2]) {
        let sibling = pigeon_crypto::mothers::device_auth_public_key();
        let device_id = self.take_device_id();
        let lists = [
            self.sign_next_own_list(|devices| {
                devices.add(device_id, sibling).unwrap();
            }),
            self.sign_next_own_list(|devices| devices.revoke(&sibling).unwrap()),
        ];
        (sibling, lists)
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
    pub(in crate::messenger) fn list_an_active_sibling(&mut self) {
        let sibling = pigeon_crypto::mothers::device_auth_public_key();
        let device_id = self.take_device_id();
        self.list_sibling(device_id, sibling);
    }

    /// A sibling that can be reached: a real device of the own account with its
    /// own profile, keys, bundle and one-time prekeys, listed as active, with
    /// the bundle served by the node.
    pub(in crate::messenger) fn list_a_reachable_sibling(&mut self) -> Sibling {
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
        let records = serve_device(
            &self.mesh,
            *self.account.account_id().unwrap().as_bytes(),
            &account,
            profile.device_key_for_test(),
            &[self.network.as_bytes().to_vec()],
            &self.clock,
        );
        profile
            .keep_private_prekeys(&records.private_prekeys)
            .unwrap();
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
    pub(in crate::messenger) fn serve_own_records(&self) {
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
    pub(in crate::messenger) fn remove_this_device(&mut self) {
        let list = self.sign_the_removal_of_this_device();
        self.observe_own_list(&list);
    }

    /// The list of [`Self::remove_this_device`], for a test that observes it
    /// later, while a messenger is open.
    pub(in crate::messenger) fn sign_the_removal_of_this_device(&mut self) -> Vec<u8> {
        let own_key = self.profile.signer().public_key().unwrap();
        self.sign_next_own_list(|devices| devices.revoke(&own_key).unwrap())
    }

    /// The own list grows to `count` active devices, so the records a first
    /// message carries no longer fit the 16 KiB frame.
    pub(in crate::messenger) fn grow_own_list(&mut self, count: u8) {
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
    pub(in crate::messenger) fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    /// Opens the profile file again, the way the next app open does: nothing
    /// but the database file survives.
    pub(in crate::messenger) fn restart(&mut self) {
        let path = self.path.clone();
        let (seed, clock) = (self.seed, self.clock.clone());
        self.profile = Profile::sharing_the_file(|| open(&path, seed, &clock));
    }

    /// Another handle of the same profile file, beside the one of the scene.
    pub(in crate::messenger) fn second_handle(&self) -> Profile {
        Profile::sharing_the_file(|| open(&self.path, self.seed, &self.clock))
    }

    /// A messenger of the own device over the mesh, on the clock of the scene.
    pub(in crate::messenger) fn messenger(&self) -> Messenger<'_, Mesh> {
        let clock: Arc<dyn Clock> = Arc::new(self.clock.clone());
        Messenger::new(self.mesh.clone(), &self.profile, clock).unwrap()
    }

    /// One run of a new messenger over `roles`.
    pub(in crate::messenger) async fn run_with(&self, roles: &NodeRoles) -> Run {
        let network = SdkNetworkId::from_proto(self.network.clone());
        self.messenger().run_due_rotations(&network, roles).await
    }

    /// One run of a new messenger over two nodes.
    pub(in crate::messenger) async fn run(&self) -> Run {
        self.run_with(&two_node_roles()).await
    }

    /// The devices a node took a message for so far, in ascending order.
    pub(in crate::messenger) fn told(&self) -> Vec<([u8; 32], u8)> {
        let mut told = self.mesh.intro_recipients();
        told.sort_unstable();
        told
    }

    /// The accounts that are still to be told, in the order the records are kept in.
    pub(in crate::messenger) fn armed(&self) -> Vec<[u8; 32]> {
        let pending = self.profile.pending_fanouts().unwrap();
        let records = pending.records.iter();
        records.map(|record| *record.account()).collect()
    }

    /// The contacts of [`Self::armed`]. The own account keeps its record in a scene whose nodes do
    /// not serve the own list.
    pub(in crate::messenger) fn armed_contacts(&self) -> Vec<[u8; 32]> {
        let own = *self.account.account_id().unwrap().as_bytes();
        let mut armed = self.armed();
        armed.retain(|account| *account != own);
        armed
    }

    /// The grant-only message the intro queue of the mesh holds for device 1 of
    /// correspondent `index`.
    pub(in crate::messenger) fn delivered_to(&self, index: usize) -> Vec<u8> {
        let peer = *self.correspondents[index].id().as_bytes();
        self.mesh
            .intro_blob_for(peer, 1)
            .expect("the grant-only message was delivered")
    }

    /// The own mailbox in the network, as stored.
    pub(in crate::messenger) fn mailbox(&self) -> OwnMailbox {
        self.profile
            .load(&SdkNetworkId::from_proto(self.network.clone()))
            .unwrap()
            .unwrap()
    }

    /// The registration the node at `address` last accepted for the own mailbox.
    pub(in crate::messenger) fn accepted_registration(&self) -> MailboxRegistration {
        self.mesh.registrations().last().expect("a registration").1
    }

    /// The rotated versions the due rounds name, by network (the link of a round
    /// to the version its run registered, `None` before the run registered one).
    pub(in crate::messenger) fn rotated_versions(&self) -> Vec<Option<u64>> {
        self.profile
            .due_rotation_rounds()
            .unwrap()
            .iter()
            .map(DueRound::rotated_version)
            .collect()
    }

    /// The rounds that are due now, by network.
    pub(in crate::messenger) fn due_rounds(&self) -> Vec<NetworkId> {
        self.profile
            .due_rotation_rounds()
            .unwrap()
            .iter()
            .map(|round| round.network().clone())
            .collect()
    }
}
