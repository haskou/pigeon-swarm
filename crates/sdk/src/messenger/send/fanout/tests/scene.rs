// SPDX-License-Identifier: AGPL-3.0-only
//! The people of the fan-out tests: the linked device with its carried grants,
//! carried correspondents and fan-out records, and correspondents with real
//! profiles, real keys, real signed records and real bundles. Argon2id runs at
//! the test cost, as for every sdk unit test.

use crate::identifiers::{
    DeviceAuthPublicKey as SdkDeviceAuthPublicKey, NetworkId as SdkNetworkId,
};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account,
    registration::{FIRST_VERSION, PublicationRoom, network_ids, one_time_prekey_batch},
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{RecordSigner, device_list::DeviceSet},
    mothers,
    registration_id::RegistrationId,
    write_grant::WriteGrant,
};
use pigeon_proto::directory::RecordKind;
use pigeon_proto::identity_records::NetworkId;

use super::mesh::Mesh;
use crate::{
    linking::GrantSender, mailbox_vault::MailboxVault as _, messenger::Messenger,
    node_roles::NodeRoles, profile::Profile, test_signing,
};

const PASSWORD: &str = "fan-out test password";

/// The class U node of the roles of a test, and its class N node.
pub(super) const OWN_NODE: &str = crate::test_profile_net::ADDRESS_ONE;
pub(super) const NAMED_NODE: &str = crate::test_profile_net::ADDRESS_TWO;

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

pub(super) fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

/// Two nodes: the own mailbox on one, every class N request on the other.
pub(super) fn two_node_roles() -> NodeRoles {
    NodeRoles::choose(&[OWN_NODE.to_owned(), NAMED_NODE.to_owned()]).unwrap()
}

/// One node that takes both classes.
pub(super) fn one_node_roles() -> NodeRoles {
    NodeRoles::choose(&[NAMED_NODE.to_owned()]).unwrap()
}

/// The mailbox a correspondent device granted the linked device, by the device
/// and its tag: the grant the provisioning carried names it.
pub(super) fn mailbox_of(tag: u8, device_id: u8) -> [u8; 32] {
    [tag.wrapping_mul(16).wrapping_add(device_id); 32]
}

/// A write grant for `mailbox` in `network` at registration version 1, as it
/// arrives on the wire.
fn grant_for(
    network: &NetworkId,
    mailbox: [u8; 32],
) -> pigeon_crypto::write_grant::ReceivedWriteGrant {
    let name = network.as_bytes();
    let mut record = vec![1, u8::try_from(name.len()).unwrap()];
    record.extend_from_slice(name);
    record.extend_from_slice(&mailbox);
    record.extend_from_slice(&[9_u8; 32]);
    record.extend_from_slice(&1_u64.to_be_bytes());
    crate::grant_node::append_node_for_tests(&mut record, 1);
    WriteGrant::parse(&record).unwrap()
}

/// An account with a real profile on its first device and a list of devices.
pub(super) struct Correspondent {
    _directory: tempfile::TempDir,
    pub(super) profile: Profile,
    pub(super) account: Account,
    /// The active devices of the list the node serves, ascending by id.
    pub(super) devices: Vec<(DeviceId, DeviceAuthPublicKey)>,
    pub(super) tag: u8,
}

impl Correspondent {
    pub(super) fn id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    pub(super) fn bytes(&self) -> [u8; 32] {
        *self.id().as_bytes()
    }

    /// The mailbox this correspondent's device `device_id` granted.
    pub(super) fn mailbox(&self, device_id: u8) -> [u8; 32] {
        mailbox_of(self.tag, device_id)
    }

    /// The key of device `device_id`.
    pub(super) fn key(&self, device_id: u8) -> DeviceAuthPublicKey {
        self.devices
            .iter()
            .find(|(id, _)| id.get() == device_id)
            .map(|(_, key)| *key)
            .expect("a device of the list")
    }
}

/// The linked device, its network and its correspondents.
pub(super) struct Scene {
    _directory: tempfile::TempDir,
    path: PathBuf,
    pub(super) network: NetworkId,
    pub(super) mesh: Mesh,
    pub(super) profile: Profile,
    pub(super) seed: &'static [u8; 64],
    pub(super) account: Account,
    pub(super) correspondents: Vec<Correspondent>,
}

impl Scene {
    /// The linked device (the account of mother A) with an own mailbox in
    /// `public`, and one correspondent per `(seed, device count)`: each is a
    /// carried correspondent with a fan-out record, a carried grant from each of
    /// its devices and a node that serves its records and bundles.
    pub(super) fn new(correspondents: &[(&'static [u8; 64], u8)]) -> Self {
        Self::in_network(b"public", correspondents)
    }

    /// As [`Scene::new`], in the network `name` instead of `public`.
    pub(super) fn in_network(name: &[u8], correspondents: &[(&'static [u8; 64], u8)]) -> Self {
        let mesh = Mesh::default();
        let network = NetworkId::new(name.to_vec()).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let seed = mothers::provisioning_a();
        let profile = Profile::open_or_create(&path, PASSWORD.as_bytes(), seed).unwrap();
        let account = profile.account(seed).unwrap();
        let records = test_signing::first_records(
            &account,
            profile.device_key_for_test(),
            network_ids(&[name.to_vec()]).unwrap(),
            &TestClock,
        )
        .unwrap();
        profile
            .keep_created_records(
                &account.account_id().unwrap(),
                &records.identity_doc,
                &records.device_list,
                &crate::identity::AccountCreation::for_tests(),
            )
            .unwrap();
        profile
            .create(&SdkNetworkId::from_proto(network.clone()), &TestClock)
            .unwrap();
        let mut scene = Self {
            _directory: directory,
            path,
            network,
            mesh,
            profile,
            seed,
            account,
            correspondents: Vec::new(),
        };
        for (tag, (seed, devices)) in correspondents.iter().enumerate() {
            let tag = u8::try_from(tag).unwrap() + 1;
            let correspondent = scene.correspondent(seed, *devices, tag);
            scene.carry(&correspondent);
            scene.correspondents.push(correspondent);
        }
        scene
    }

    /// An account of `seed` with `device_count` devices, each with a bundle and
    /// three one-time prekeys at the node; the profile is on device 1, which is
    /// the only one that can open a blob.
    pub(super) fn correspondent(
        &self,
        seed: &'static [u8; 64],
        device_count: u8,
        tag: u8,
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
                    crate::test_seed::from_provisioning(seed).unwrap(),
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
            let mut records = test_signing::first_records(
                account,
                key,
                network_ids(&[self.network.as_bytes().to_vec()]).unwrap(),
                &TestClock,
            )
            .unwrap();
            let batch = one_time_prekey_batch(
                &account.batch_signer(key).unwrap(),
                &mut records.private_prekeys,
                b"mesh node",
                FIRST_VERSION,
                PublicationRoom::check(0, 3).unwrap(),
                &|_| false,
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
        let list = test_signing::device_list(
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
            first_records.identity_doc,
        );
        self.mesh
            .serve_record(*id.as_bytes(), RecordKind::DeviceList, list);
        Correspondent {
            _directory: directory,
            profile,
            account: first,
            devices: keyed,
            tag,
        }
    }

    /// The provisioning carried `correspondent`: its account is an accepted
    /// correspondent with a fan-out record, and each of its devices granted a
    /// mailbox in `public`.
    pub(super) fn carry(&self, correspondent: &Correspondent) {
        let all: Vec<u8> = correspondent
            .devices
            .iter()
            .map(|(id, _)| id.get())
            .collect();
        self.carry_with_grants(correspondent, &all);
    }

    /// As [`Scene::carry`], with a grant only from the devices `granting`.
    pub(super) fn carry_with_grants(&self, correspondent: &Correspondent, granting: &[u8]) {
        self.profile
            .add_correspondent_crypto(&correspondent.id())
            .unwrap();
        self.profile.plant_fanout(&correspondent.bytes()).unwrap();
        for (device_id, key) in &correspondent.devices {
            if granting.contains(&device_id.get()) {
                self.hold_grant(correspondent, *device_id, key);
            }
        }
    }

    /// This device holds a grant of `device_id` of `correspondent` for the network.
    pub(super) fn hold_grant(
        &self,
        correspondent: &Correspondent,
        device_id: DeviceId,
        key: &DeviceAuthPublicKey,
    ) {
        let sender = GrantSender::of_device(
            &correspondent.id(),
            &SdkDeviceAuthPublicKey::from_crypto(*key),
        );
        let grant = grant_for(&self.network, correspondent.mailbox(device_id.get()));
        self.profile
            .store_linked_device_grants(&sender, &[grant], key)
            .unwrap();
    }

    /// As [`Scene::hold_grant`], with the sealed key of the stored record
    /// damaged: the header reads, the key does not open.
    pub(super) fn hold_unopenable_grant(
        &self,
        correspondent: &Correspondent,
        device_id: DeviceId,
        key: &DeviceAuthPublicKey,
    ) {
        self.profile
            .damage_the_grant_stored_by(|| self.hold_grant(correspondent, device_id, key));
    }

    /// A messenger of the linked device over the mesh.
    pub(super) fn messenger(&self) -> Messenger<'_, Mesh> {
        Messenger::new(self.mesh.clone(), &self.profile, clock()).unwrap()
    }

    /// The node serves a new `DeviceList` of `correspondent`, version
    /// `version`, with `devices`.
    pub(super) fn serve_list(
        &self,
        correspondent: &Correspondent,
        version: u64,
        devices: &DeviceSet,
    ) {
        let identity = correspondent.account.identity().unwrap();
        let identity_pq = correspondent.account.identity_pq().unwrap();
        let list = test_signing::device_list(
            &RecordSigner::new(&identity, &identity_pq).unwrap(),
            version,
            devices,
        )
        .unwrap();
        self.mesh
            .serve_record(correspondent.bytes(), RecordKind::DeviceList, list);
    }

    /// The devices of `correspondent` as a set, as the node first served them.
    pub(super) fn devices_of(correspondent: &Correspondent) -> DeviceSet {
        let mut devices = DeviceSet::new();
        for (device_id, key) in &correspondent.devices {
            devices.add(*device_id, *key).unwrap();
        }
        devices
    }

    /// Opens the profile file again, the way the next run does: nothing but the
    /// database file survives.
    pub(super) fn restart(&mut self) {
        let path = self.path.clone();
        self.profile = Profile::sharing_the_file(|| {
            Profile::open_or_create(&path, PASSWORD.as_bytes(), self.seed)
        })
        .unwrap();
    }

    /// The account removed this device: its own key is revoked in the list the
    /// profile observed (spec 4.9 removed state; ADR 0027 section 2.4).
    pub(super) fn remove_this_device(&self) {
        let id = self.account.account_id().unwrap();
        let own_key = self.profile.signer().public_key().unwrap();
        let mut devices = DeviceSet::new();
        devices
            .add(self.profile.device_id().to_crypto(), own_key)
            .unwrap();
        let sibling = pigeon_crypto::mothers::device_auth_public_key();
        devices.add(DeviceId::new(2).unwrap(), sibling).unwrap();
        devices.revoke(&own_key).unwrap();
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        let removing = test_signing::device_list(
            &RecordSigner::new(&identity, &identity_pq).unwrap(),
            FIRST_VERSION + 1,
            &devices,
        )
        .unwrap();
        self.profile
            .observe_received_own_list(&id, self.account.keys().unwrap(), &removing)
            .unwrap();
    }

    /// The own `DeviceList` of this device grows to `count` active devices, so
    /// the records a first message carries no longer fit the 16 KiB frame.
    pub(super) fn grow_own_list(&self, count: u8) {
        let id = self.account.account_id().unwrap();
        let own_key = self.profile.signer().public_key().unwrap();
        let mut devices = DeviceSet::new();
        devices
            .add(self.profile.device_id().to_crypto(), own_key)
            .unwrap();
        for number in 2..=count {
            let key = pigeon_crypto::mothers::device_auth_public_key();
            devices.add(DeviceId::new(number).unwrap(), key).unwrap();
        }
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let list = test_signing::device_list(&signer, FIRST_VERSION + 1, &devices).unwrap();
        let doc = signer
            .identity_doc(
                FIRST_VERSION + 1,
                network_ids(&[self.network.as_bytes().to_vec()]).unwrap(),
                None,
            )
            .unwrap();
        self.profile
            .keep_published_records(&id, &doc, &list)
            .unwrap();
    }
}
