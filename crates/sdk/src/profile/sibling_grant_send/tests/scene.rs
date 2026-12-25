// SPDX-License-Identifier: AGPL-3.0-only
//! The household of the sibling-step tests: one account (the test mother A) on
//! real devices, each a real profile (`SQLCipher` file, Argon2id at the test
//! cost) with its own keys, its own bundle and one-time prekeys at the node, and
//! a kept own list that names them all. Device 1 is the rotating device; the
//! siblings are the others. The only double is the network (`mesh`).

use crate::identifiers::{
    DeviceAuthPublicKey as SdkDeviceAuthPublicKey, DeviceId as SdkDeviceId,
    NetworkId as SdkNetworkId,
};
use crate::linking::OfferedListing;
use crate::profile::environment::ProfileEnvironment;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{account::Account, payload::BlobSource, registration::FirstRecords};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, observation::intended::ListIntent},
    },
    mailbox_write_key::MailboxWriteKey,
    mothers,
    registration_id::RegistrationId,
    write_grant::WriteGrant,
};
use pigeon_proto::directory::RecordKind;
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::received_grants;

use super::mesh::Mesh;
use crate::test_network::network;
use crate::{
    error::SdkError,
    identity::AccountCreation,
    mailbox_vault::MailboxVault as _,
    profile::{
        Profile, Received, SiblingAnswer, devices::grants::gate::Held,
        directory::address::sender_address,
    },
    test_support::{correspondent::serve_device, signing},
};

const PASSWORD: &str = "sibling step test password";

/// The class N node of a test, and a second one.
pub(super) const NODE: &str = "class-n-node";
pub(super) const OTHER_NODE: &str = "other-class-n-node";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

pub(super) fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

/// The network of the rotation.
pub(super) fn public() -> NetworkId {
    network(b"public")
}

/// One device of the household: a real profile on its own file.
pub(super) struct Device {
    _directory: tempfile::TempDir,
    pub(super) profile: Profile,
    pub(super) account: Account,
    pub(super) key: DeviceAuthPublicKey,
    pub(super) id: u8,
}

impl Device {
    /// The hash of this device's key, the way an intro blob names it.
    pub(super) fn key_hash(&self) -> [u8; 32] {
        self.key.device_address_hash()
    }
}

/// What became of the messages of one step: how many a node stored, and how many none did.
#[derive(Debug, Default)]
pub(super) struct SiblingReport {
    pub(super) sent: usize,
    pub(super) pending: usize,
}

/// The devices of one account and the network that serves them.
pub(super) struct Household {
    pub(super) mesh: Mesh,
    /// The devices in id order; `devices[0]` is the rotating device 1.
    pub(super) devices: Vec<Device>,
    identity_doc: Vec<u8>,
}

impl Household {
    /// `count` devices of the account of mother A, ids 1 to `count`. Every
    /// device has a bundle and three one-time prekeys at the node, the baseline
    /// of its own account and the kept own list of version 2 that names all of
    /// them; the node serves that list.
    pub(super) fn new(count: u8) -> Self {
        let seed = mothers::provisioning_a();
        let own_id = Account::from_seed_bytes(seed, RegistrationId::generate())
            .unwrap()
            .account_id()
            .unwrap();
        let mesh = Mesh::default();
        let mut devices = Vec::new();
        let mut firsts = Vec::new();
        for id in 1..=count {
            let directory = tempfile::tempdir().unwrap();
            let profile = Profile::open_or_create_as_device_in(
                &directory.path().join("profile.db"),
                PASSWORD.as_bytes(),
                seed,
                SdkDeviceId::from_crypto(DeviceId::new(id).unwrap()),
                &ProfileEnvironment::for_open(),
            )
            .unwrap();
            let account = profile.account(seed).unwrap();
            let records = serve_device(
                &mesh,
                *own_id.as_bytes(),
                &account,
                profile.device_key_for_test(),
                &[public().as_bytes().to_vec()],
                &TestClock,
            );
            profile
                .keep_private_prekeys(&records.private_prekeys)
                .unwrap();
            // A mailbox in `public`: the keep of a sibling's grant needs one
            // (spec section 4.5.5, step 4 of the own-device keep rule).
            profile
                .create(&SdkNetworkId::from_proto(public()), &TestClock)
                .unwrap();
            // The inbox is open at the test node, so a grant of this mailbox names a node.
            crate::profile::test_mailboxes::register_at_the_test_node(&profile, &public());
            let key = profile.signer().public_key().unwrap();
            firsts.push((records.identity_doc, records.device_list));
            devices.push(Device {
                _directory: directory,
                profile,
                account,
                key,
                id,
            });
        }
        let identity_doc = firsts[0].0.clone();
        let household = Self {
            mesh,
            devices,
            identity_doc,
        };
        let joint = household.sign_list(2, &household.listing());
        for (device, (doc, first_list)) in household.devices.iter().zip(&firsts) {
            device
                .profile
                .keep_created_records(
                    &household.account_id(),
                    doc,
                    first_list,
                    &AccountCreation::for_tests(),
                )
                .unwrap();
            device
                .profile
                .keep_published_records(&household.account_id(), doc, &joint)
                .unwrap();
        }
        household.mesh.serve_records(
            household.account_bytes(),
            household.identity_doc.clone(),
            joint,
        );
        household
    }

    /// The rotating device, device 1.
    pub(super) fn rotating(&self) -> &Device {
        &self.devices[0]
    }

    /// The sibling with id `id`.
    pub(super) fn device(&self, id: u8) -> &Device {
        &self.devices[usize::from(id) - 1]
    }

    pub(super) fn account_id(&self) -> AccountId {
        self.rotating().account.account_id().unwrap()
    }

    /// Every device, its key active.
    pub(super) fn listing(&self) -> DeviceSet {
        let mut devices = DeviceSet::new();
        for device in &self.devices {
            devices
                .add(DeviceId::new(device.id).unwrap(), device.key)
                .unwrap();
        }
        devices
    }

    /// `devices` at `version`, signed with the keys of the account.
    pub(super) fn sign_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        let account = &self.rotating().account;
        let identity = account.identity().unwrap();
        let identity_pq = account.identity_pq().unwrap();
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        signing::device_list(&signer, version, devices).unwrap()
    }

    /// A full list at `version` under the checkpoint `(floor, 1)` that lists
    /// the devices `ids` as first listed at version 2, the version of the
    /// household's joint list, and holds no entry for any other device.
    pub(super) fn sign_full_list(&self, version: u64, floor: u64, ids: &[u8]) -> Vec<u8> {
        let account = &self.rotating().account;
        let entries: Vec<_> = ids
            .iter()
            .map(|id| signing::live(*id, self.device(*id).key, 2))
            .collect();
        signing::checkpoint_list(
            &account.identity().unwrap(),
            &account.identity_pq().unwrap(),
            version,
            floor,
            1,
            &entries,
        )
    }

    /// The listing with the key of device `id` revoked.
    pub(super) fn listing_without(&self, id: u8) -> DeviceSet {
        let mut devices = self.listing();
        devices.revoke(&self.device(id).key).unwrap();
        devices
    }

    /// The node serves `list` as the own `DeviceList` from now on.
    pub(super) fn serve(&self, list: Vec<u8>) {
        self.mesh
            .serve_record(self.account_bytes(), RecordKind::DeviceList, list);
    }

    /// The account of the household as the node names it.
    pub(super) fn account_bytes(&self) -> [u8; 32] {
        *self.account_id().as_bytes()
    }

    /// How many bundle fetches asked for device `id`, whichever account the
    /// request named: the step asks the own account only.
    pub(super) fn bundle_fetches_of(&self, id: u8) -> usize {
        self.mesh.bundle_fetches_by_device(id)
    }

    /// The one-time prekeys of device `id` the node still holds.
    pub(super) fn one_time_prekeys_left(&self, id: u8) -> usize {
        self.mesh.one_time_prekeys_left(self.account_bytes(), id)
    }

    /// The rotating device keeps `list` as a list it signed (a plain keep).
    pub(super) fn keep(&self, list: &[u8]) {
        self.rotating()
            .profile
            .keep_published_records(&self.account_id(), &self.identity_doc, list)
            .unwrap();
    }

    /// The rotating device keeps version 3 of the own list, which lists every
    /// device and offers the key of device 2 (a linking that is not settled),
    /// so the set is not handed out.
    pub(super) fn keep_an_unsettled_list(&self) {
        let rotating = self.rotating();
        let key = self.device(2).key;
        let identity = rotating.account.identity().unwrap();
        let identity_pq = rotating.account.identity_pq().unwrap();
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let list = signing::device_list_with_intent(
            &signer,
            3,
            &self.listing(),
            &ListIntent {
                listed: Some(&key),
                revoked: &[],
            },
        )
        .unwrap();
        rotating
            .profile
            .keep_offered_records(
                &self.account_id(),
                &self.identity_doc,
                list,
                &OfferedListing::for_test(SdkDeviceAuthPublicKey::from_crypto(key)),
            )
            .unwrap();
    }

    /// The rotating device learns `list` on a path of ADR 0027 section 2.2 (an
    /// attached list): the observed set takes it, the kept list does not.
    pub(super) fn learn(&self, list: &[u8]) {
        let rotating = self.rotating();
        rotating
            .profile
            .observe_received_own_list(&self.account_id(), rotating.account.keys().unwrap(), list)
            .unwrap();
    }

    /// The grant of the new mailbox of the rotating device: a real fresh write
    /// key, the network `public`, registration version 2.
    pub(super) fn new_grant() -> WriteGrant {
        Self::grant_at(2)
    }

    /// As [`Household::new_grant`], at registration version `version`.
    pub(super) fn grant_at(version: u64) -> WriteGrant {
        WriteGrant::new(
            public(),
            MailboxId::new([7; 32]),
            &MailboxWriteKey::generate_for_tests().unwrap(),
            version,
            crate::grant_node::node_for_tests(1),
        )
    }

    /// One message for each other device the step finds, over `nodes`, for `grant`: what a
    /// fan-out that told none of them yet asks of the step.
    pub(super) async fn run_with(
        &self,
        nodes: &[&str],
        grant: &WriteGrant,
    ) -> Result<SiblingReport, SdkError> {
        let profile = &self.rotating().profile;
        let handle = profile.device_account().unwrap();
        let mut report = SiblingReport::default();
        let step = profile.sibling_step(&handle, &self.mesh, nodes, grant, clock());
        let Some(mut step) = step.await? else {
            return Ok(report);
        };
        for device_id in step.device_ids() {
            let Some(sibling) = profile.sibling_in(&step, device_id)? else {
                continue;
            };
            match profile.send_to_sibling(&mut step, &sibling).await? {
                SiblingAnswer::Stored => report.sent += 1,
                SiblingAnswer::Refused | SiblingAnswer::NotSealed | SiblingAnswer::Silent => {
                    report.pending += 1;
                }
            }
        }
        Ok(report)
    }

    /// One run over the one class N node with a fresh grant.
    pub(super) async fn run(&self) -> Result<SiblingReport, SdkError> {
        self.run_with(&[NODE], &Self::new_grant()).await
    }

    /// Whether the sibling `id` opens `blob` as the message of an own device
    /// that carries no text: the first message of a sibling, through the
    /// receive path of the profile.
    pub(super) fn opens_as_control(&self, id: u8, blob: &[u8]) -> bool {
        let device = self.device(id);
        matches!(
            device.profile.inbox(clock()).open(&device.account, blob),
            Ok(Received::Control)
        )
    }
}

impl Household {
    /// The node serves, in the slot of device `id`, a real bundle and one-time
    /// prekeys of device `id` of another account (the test mother B): signed by
    /// that account, valid for a session start, but not the bundle of the
    /// sibling the own list names. What a hostile class N node would answer.
    pub(super) fn serve_a_bundle_of_another_account(&self, id: u8) {
        self.serve_a_bundle_made_by(mothers::provisioning_b(), id);
    }

    /// The first records of device `id` of the account of `seed`, made for a fresh
    /// device key; the node serves the bundle and its one-time prekeys in the slot
    /// of device `id` of the own account.
    pub(super) fn serve_a_bundle_made_by(&self, seed: &[u8; 64], id: u8) -> FirstRecords {
        let account = Account::for_device(
            crate::test_support::seed::from_provisioning(seed).unwrap(),
            DeviceId::new(id).unwrap(),
            RegistrationId::generate(),
        );
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        serve_device(
            &self.mesh,
            self.account_bytes(),
            &account,
            &key,
            &[public().as_bytes().to_vec()],
            &TestClock,
        )
    }

    /// The own list grows to thirty devices (ids 3 to 30 are keys no device
    /// holds), so the records a first message carries no longer fit the 16 KiB
    /// frame; the rotating device keeps the list and the node serves it.
    pub(super) fn list_thirty_devices(&self) {
        let mut devices = self.listing();
        for id in 3..=30 {
            devices
                .add(DeviceId::new(id).unwrap(), key_below(&self.device(2).key))
                .unwrap();
        }
        let list = self.sign_list(3, &devices);
        self.keep(&list);
        self.serve(list);
    }

    /// Sibling `id` reads `blob` from its intro queue and keeps what it held:
    /// the open on the receive path (steps 1 to 4 of the own-device keep rule),
    /// a list a node served in this open, and the keep (steps 5 and 6). The
    /// open must hold a sibling's grant, else the test fails.
    pub(super) fn reads_and_keeps(&self, id: u8, blob: &[u8]) {
        let device = self.device(id);
        let opened =
            device
                .profile
                .inbox(clock())
                .open_from(&device.account, blob, BlobSource::IntroQueue);
        let held = opened.ok().and_then(|(_, held)| held);
        assert!(
            matches!(held, Some(Held::Own(_))),
            "the open of device {id} holds a sibling's grant"
        );
        if let Some(Held::Own(held)) = held {
            device.profile.mark_own_list_served_for_a_test();
            device.profile.keep_own_grant(held);
        }
    }

    /// The registration version of the grant sibling `id` keeps from the
    /// rotating device in `public`, or `None`.
    pub(super) fn kept_version(&self, id: u8) -> Option<u64> {
        let address = sender_address(&self.account_id(), &self.rotating().key);
        received_grants::held_version(&self.device(id).profile.database, &address, &public())
            .unwrap()
    }

    /// How many grants, from any sender, sibling `id` keeps.
    pub(super) fn kept_count(&self, id: u8) -> usize {
        received_grants::held(&self.device(id).profile.database)
            .unwrap()
            .len()
    }
}

/// A key that no device of the household holds, smaller than `key` in the byte
/// order that decides which key of one id is the holder.
pub(super) fn key_below(key: &DeviceAuthPublicKey) -> DeviceAuthPublicKey {
    loop {
        let candidate = pigeon_crypto::mothers::device_auth_public_key();
        if candidate.serialize() < key.serialize() {
            return candidate;
        }
    }
}

/// The device ids a stored blob was for, ascending.
pub(super) fn stored_devices(home: &Household) -> Vec<u8> {
    let mut devices: Vec<u8> = home
        .mesh
        .stored_intros()
        .iter()
        .map(|intro| intro.device_id)
        .collect();
    devices.sort_unstable();
    devices
}
