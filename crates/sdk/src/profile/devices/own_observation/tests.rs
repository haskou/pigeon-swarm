// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notice in a real profile: a
//! `SQLCipher` file in a temporary directory at its production Argon2id cost,
//! accounts and lists really signed (`XEdDSA` and ML-DSA-87). A restart is the
//! profile dropped and opened again from its file. Only the transport is
//! absent: the lists are handed to the observation functions the paths call.

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use crate::identifiers::DeviceId as SdkDeviceId;
pub(crate) use crate::test_support::seed::device_id as device;
use std::path::PathBuf;

use pigeon_core::rotation::rounds::Round;
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{
        AccountKeys, RecordSigner,
        device_list::{
            DeviceSet,
            observation::intended::{IntendedDeviceList, ListIntent},
        },
    },
    mothers,
    seed::Seed,
};
use pigeon_platform::clock::ManualClock;

use pigeon_store::own_device_notices::{self, StoredNotice};

use super::{
    OwnDeviceEvent,
    notices::{OwnDeviceNoticeKind as SdkNoticeKind, StoredNotice as SdkStoredNotice},
};
use crate::{
    error::SdkError,
    new_device_draft::ProfileEnvironment,
    profile::{Profile, test_mailboxes::add_own_mailbox},
    test_network::network,
    test_support::account::TestAccount,
};

mod answers;
mod cap;
mod compaction;
mod exemption;
mod keep;
mod key_checks;
pub(crate) mod planted;
mod revoking;
mod rotation;
mod source;
mod stored_state;
mod stream;

/// Test account A of the shared mothers of `pigeon-crypto`.
const SEED: &[u8; 64] = mothers::provisioning_a();

/// The seed of every scene's account.
pub(crate) fn seed() -> Seed {
    crate::test_support::seed::from_provisioning(SEED).unwrap()
}
pub(crate) const PASSWORD: &str = "own observation test password";
/// The time every scene starts at, in Unix seconds: a day in 2027.
pub(crate) const NOW_SECONDS: u64 = 1_800_000_000;

/// A profile of one account on disk, with the account's real signing keys.
pub(crate) struct Scene {
    pub(crate) directory: tempfile::TempDir,
    pub(crate) path: PathBuf,
    pub(crate) profile: Profile,
    /// The wall clock of the profile: the rotation schedule reads its deadlines
    /// from it, and a test moves it by hand.
    pub(crate) clock: ManualClock,
    account: TestAccount,
}

pub(crate) fn new_key() -> DeviceAuthPublicKey {
    pigeon_crypto::mothers::device_auth_public_key()
}

/// A device key that sorts above `key`: on one id it wins over `key`, which
/// is then on standby.
pub(crate) fn key_larger_than(key: &DeviceAuthPublicKey) -> DeviceAuthPublicKey {
    loop {
        let candidate = new_key();
        if candidate.serialize() > key.serialize() {
            return candidate;
        }
    }
}

impl Scene {
    /// A new profile, with no baseline yet.
    pub(crate) fn new() -> Self {
        Self::of_account(TestAccount::provisioning_a())
    }

    /// As [`Scene::new`], for an account whose identity document lists `networks`.
    pub(crate) fn in_networks(networks: &[&[u8]]) -> Self {
        Self::of_account(TestAccount::in_networks(SEED, networks))
    }

    fn of_account(account: TestAccount) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let clock = ManualClock::at_unix_secs(NOW_SECONDS);
        let profile = Self::open_at(&path, &clock);
        add_own_mailbox(&profile, b"public");
        Self {
            directory,
            path,
            profile,
            clock,
            account,
        }
    }

    /// Every file of the profile folder as it is now, as a backup copies them.
    pub(crate) fn backup(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let entries = std::fs::read_dir(self.directory.path()).unwrap();
        let read = |path: PathBuf| (path.clone(), std::fs::read(path).unwrap());
        entries.map(|entry| read(entry.unwrap().path())).collect()
    }

    /// The profile is closed, and `backup` is put back over its files and opened.
    pub(crate) fn restored(self, backup: &[(PathBuf, Vec<u8>)]) -> Self {
        let Self {
            directory,
            path,
            profile,
            clock,
            account,
        } = self;
        drop(profile);
        for (path, bytes) in backup {
            pigeon_test_support::files::write(path, bytes).unwrap();
        }
        let profile = Self::open_at(&path, &clock);
        Self {
            directory,
            path,
            profile,
            clock,
            account,
        }
    }

    fn open_at(path: &std::path::Path, clock: &ManualClock) -> Profile {
        let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
        Profile::open_or_create_in(path, PASSWORD.as_bytes(), SEED, &environment).unwrap()
    }

    /// A start of the application: the profile is dropped and opened again
    /// from its file.
    pub(crate) fn restart(self) -> Self {
        let Self {
            directory,
            path,
            profile,
            clock,
            account,
        } = self;
        drop(profile);
        let profile = Self::open_at(&path, &clock);
        Self {
            directory,
            path,
            profile,
            clock,
            account,
        }
    }

    pub(crate) fn signer(&self) -> RecordSigner<'_> {
        self.account.signer()
    }

    pub(crate) fn keys(&self) -> AccountKeys {
        self.account.keys()
    }

    pub(crate) fn account_id(&self) -> AccountId {
        self.account.account_id()
    }

    pub(crate) fn own_key(&self) -> DeviceAuthPublicKey {
        self.profile.signer().public_key().unwrap()
    }

    pub(crate) fn own_id(&self) -> DeviceId {
        self.profile.device_id().to_crypto()
    }

    /// The signed bytes of a `DeviceList` at `version` with `devices`.
    pub(crate) fn list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        self.account.list(version, devices)
    }

    /// The signed bytes of a `DeviceList` at `version` with the checkpoint
    /// `(floor, count)` and chosen `added_at` values (spec §3.10.4 point 7).
    pub(crate) fn checkpoint_list(
        &self,
        version: u64,
        floor: u64,
        compacted_count: u32,
        entries: &[crate::test_support::signing::CheckpointEntry],
    ) -> Vec<u8> {
        self.account
            .checkpoint_list(version, floor, compacted_count, entries)
    }

    /// A list signed for linking step A9: `offered` listed, with the
    /// tombstones of `failure_rule`.
    pub(crate) fn offering_list(
        &self,
        version: u64,
        devices: &DeviceSet,
        offered: &DeviceAuthPublicKey,
        failure_rule: &[DeviceAuthPublicKey],
    ) -> IntendedDeviceList {
        crate::test_support::signing::device_list_with_intent(
            &self.signer(),
            version,
            devices,
            &ListIntent {
                listed: Some(offered),
                revoked: failure_rule,
            },
        )
        .unwrap()
    }

    /// A join signed by reconcile, with the tombstones of `failure_rule` as
    /// its only intended change.
    pub(crate) fn joined_list(
        &self,
        version: u64,
        devices: &DeviceSet,
        failure_rule: &[DeviceAuthPublicKey],
    ) -> IntendedDeviceList {
        crate::test_support::signing::device_list_with_intent(
            &self.signer(),
            version,
            devices,
            &ListIntent {
                listed: None,
                revoked: failure_rule,
            },
        )
        .unwrap()
    }

    pub(crate) fn identity_doc(&self) -> Vec<u8> {
        self.account.identity_doc()
    }

    /// The signed bytes of an `IdentityDoc` at `version` that lists `networks`, as another device
    /// of the account signs it.
    pub(crate) fn doc(&self, version: u64, networks: &[&str]) -> Vec<u8> {
        let networks = networks.iter().map(|name| network(name.as_bytes()));
        let signed = self
            .signer()
            .identity_doc(version, networks.collect(), None);
        signed.unwrap()
    }

    /// The `IdentityDoc` that the profile keeps.
    pub(crate) fn kept_doc(&self) -> Vec<u8> {
        let kept = self.profile.kept_own_records().unwrap().unwrap();
        kept.identity_doc_bytes().to_vec()
    }

    /// The devices of the first list: this device alone.
    pub(crate) fn first_devices(&self) -> DeviceSet {
        TestAccount::first_devices(&self.profile)
    }

    /// Account creation: keeps the first list, which writes the baseline.
    pub(crate) fn baseline(&self) {
        self.account.keep_first_records(&self.profile);
    }

    /// Hands the bytes of a list to the observation step of the received paths.
    pub(crate) fn receive(&self, bytes: &[u8]) -> Result<(), SdkError> {
        self.profile
            .observe_received_own_list(&self.account_id(), &self.keys(), bytes)
    }

    /// Keeps `bytes` as a list this device signed, as reconcile does.
    pub(crate) fn keep_plain(&self, bytes: &[u8]) -> Result<(), SdkError> {
        self.profile
            .keep_published_records(&self.account_id(), &self.identity_doc(), bytes)
    }

    /// Keeps a join signed by reconcile with its intended change.
    pub(crate) fn keep_joined(&self, signed: IntendedDeviceList) -> Result<(), SdkError> {
        self.profile
            .keep_joined_records(&self.account_id(), &self.identity_doc(), signed)
            .map(drop)
    }

    /// Keeps a revocation the user confirmed, with the witness of its gate.
    pub(crate) fn keep_revoking(
        &self,
        signed: IntendedDeviceList,
        witness: &crate::own_list::RevocationWitness,
    ) -> Result<(), SdkError> {
        self.profile
            .keep_revoking_records(&self.account_id(), &self.identity_doc(), signed, witness)
            .map(drop)
    }

    /// Makes this device a removed one: after the baseline, a received list
    /// revokes its own key and lists another device (ADR 0027 section 2.4).
    pub(crate) fn remove_this_device(&self) {
        self.baseline();
        let mut devices = self.first_devices();
        devices.add(device(2), new_key()).unwrap();
        devices.revoke(&self.own_key()).unwrap();
        self.receive(&self.list(2, &devices)).unwrap();
        assert!(matches!(
            self.profile.refuse_sending_when_removed(),
            Err(SdkError::OwnDeviceRemoved)
        ));
    }

    /// Overwrites the stored record `name` with `value`, as damage would.
    pub(crate) fn damage(&self, name: &str, value: &[u8]) {
        self.profile.database.put(name, value).unwrap();
    }

    /// Every record of `profile`'s store, by name.
    pub(crate) fn every_record(profile: &Profile) -> std::collections::BTreeMap<String, Vec<u8>> {
        profile
            .database
            .names_with_prefix("")
            .unwrap()
            .into_iter()
            .map(|name| {
                let value = profile.database.get(&name).unwrap().unwrap().to_vec();
                (name, value)
            })
            .collect()
    }

    /// The keys of the rotation schedule (rotated for and in a round, of every
    /// mailbox), in ascending byte order, or `None` when none is held.
    pub(crate) fn rotation_mark_keys(&self) -> Option<Vec<Vec<u8>>> {
        let held = pigeon_store::rotation_mark::load(&self.profile.database).unwrap()?;
        let keys: std::collections::BTreeSet<Vec<u8>> = held
            .networks()
            .filter_map(|network| held.mailbox(network))
            .flat_map(|mailbox| {
                let pending = mailbox.rounds().iter().flat_map(Round::keys);
                mailbox.rotated_for().chain(pending)
            })
            .map(|key| key.serialize().to_vec())
            .collect();
        Some(keys.into_iter().collect())
    }

    pub(crate) fn pending(&self) -> Vec<StoredNotice> {
        own_device_notices::pending_notices(&self.profile.database).unwrap()
    }

    /// The pending notices as the public query returns them.
    pub(crate) fn pending_through_the_api(&self) -> Vec<SdkStoredNotice> {
        self.profile.pending_own_device_notices().unwrap()
    }

    pub(crate) fn kinds(
        &self,
    ) -> Vec<pigeon_crypto::identity_records::device_list::observation::notice::OwnDeviceNoticeKind>
    {
        self.pending()
            .iter()
            .map(|stored| stored.notice().kind())
            .collect()
    }
}

#[test]
fn a_key_another_device_added_raises_device_added_and_an_event_after_the_commit() {
    let scene = Scene::new();
    scene.baseline();
    let mut events = scene.profile.own_device_events().unwrap().unwrap();
    let mut devices = scene.first_devices();
    let other = new_key();
    devices.add(device(2), other).unwrap();

    scene.receive(&scene.list(2, &devices)).unwrap();

    let pending = scene.pending_through_the_api();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].notice().kind(), SdkNoticeKind::DeviceAdded);
    assert_eq!(
        pending[0].notice().key(),
        Some((
            SdkDeviceId::from_crypto(device(2)),
            SdkDeviceAuthPublicKey::from_crypto(other)
        ))
    );
    match events.try_next() {
        Some(OwnDeviceEvent::OwnDeviceListNotice { change_id, notices }) => {
            assert_eq!(change_id, pending[0].change_id());
            assert_eq!(notices, pending);
        }
        other => panic!("expected the change event, got {other:?}"),
    }
}

#[test]
fn a_replayed_list_raises_nothing_and_queues_no_second_event() {
    let scene = Scene::new();
    scene.baseline();
    let mut events = scene.profile.own_device_events().unwrap().unwrap();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    let bytes = scene.list(2, &devices);
    scene.receive(&bytes).unwrap();
    assert!(events.try_next().is_some());

    scene.receive(&bytes).unwrap();

    assert_eq!(scene.pending().len(), 1);
    assert!(events.try_next().is_none());
}

#[test]
fn a_list_that_does_not_verify_teaches_nothing_and_is_not_an_error_of_this_step() {
    let scene = Scene::new();
    scene.baseline();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    let mut bytes = scene.list(2, &devices);
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;

    scene.receive(&bytes).unwrap();

    assert_eq!(scene.pending(), []);
}

#[test]
fn a_profile_with_no_baseline_observes_nothing() {
    let scene = Scene::new();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();

    scene.receive(&scene.list(2, &devices)).unwrap();

    assert_eq!(scene.pending(), []);
    assert!(
        scene
            .profile
            .observed_device_set(&scene.account_id())
            .unwrap()
            .is_empty()
    );
}

/// The seed of an account that is not the scene's: test account B of the
/// shared mothers of `pigeon-crypto`.
const OTHER_SEED: &[u8; 64] = mothers::provisioning_b();

/// The account of [`OTHER_SEED`], with its real record signer.
fn other_account() -> pigeon_core::account::Account {
    pigeon_core::account::Account::from_seed_bytes(
        OTHER_SEED,
        pigeon_crypto::registration_id::RegistrationId::generate(),
    )
    .unwrap()
}

/// The account keys of `account`, from its real record signer.
fn keys_of(account: &pigeon_core::account::Account) -> AccountKeys {
    RecordSigner::new(
        &account.identity().unwrap(),
        &account.identity_pq().unwrap(),
    )
    .unwrap()
    .keys()
    .clone()
}

/// A list of the scene's account that adds a key under device 2, and that key.
fn list_adding_a_device(scene: &Scene) -> (Vec<u8>, DeviceAuthPublicKey) {
    let added = new_key();
    let mut devices = scene.first_devices();
    devices.add(device(2), added).unwrap();
    (scene.list(2, &devices), added)
}

/// `bytes` as a node serves them for the account `asked`.
async fn served_for(asked: &AccountId, bytes: Vec<u8>) -> crate::directory::ServedDeviceList {
    crate::directory::DirectoryClient::new(crate::linking::ListNode::serving(bytes))
        .fetch_device_list(*asked.as_bytes())
        .await
        .unwrap()
}

fn raised(scene: &Scene, added: DeviceAuthPublicKey) -> bool {
    scene
        .pending()
        .iter()
        .any(|stored| stored.notice().key() == Some((device(2), added)))
}

/// X1 of `ServedDeviceList` (ADR 0027 section 2.2): the step runs on the served
/// bytes before the asked account is compared, so a valid own list served for
/// a fetch of another account still raises its notice, and its bytes are then
/// refused: they never leave as the own list.
#[tokio::test]
async fn a_served_list_of_another_account_is_refused_by_the_observation_exit() {
    let scene = Scene::new();
    scene.baseline();
    let (own_list, added) = list_adding_a_device(&scene);
    let other = other_account().account_id().unwrap();
    let served = served_for(&other, own_list).await;

    let observed = served.observe_crypto(&scene.profile, &scene.account_id(), &scene.keys());

    assert!(matches!(
        observed,
        Err(SdkError::ServedListOfAnotherAccount)
    ));
    assert!(
        raised(&scene, added),
        "the own list raised its notice first"
    );
}

/// X1 binds its account to the profile: the step under another account would
/// be a silent no-op, and the bytes would leave unobserved.
#[tokio::test]
async fn the_observation_exit_refuses_an_account_that_is_not_the_profiles() {
    let scene = Scene::new();
    scene.baseline();
    let (own_list, added) = list_adding_a_device(&scene);
    let stranger = other_account();
    let other = stranger.account_id().unwrap();
    let other_keys = keys_of(&stranger);
    let served = served_for(&other, own_list).await;

    // `other` with its own keys: the keys check holds, so only the account
    // check can refuse.
    let observed = served.observe_crypto(&scene.profile, &other, &other_keys);

    assert!(matches!(
        observed,
        Err(SdkError::ObservationOfAnotherAccount)
    ));
    assert!(!raised(&scene, added), "nothing was observed");
}

/// X1 binds its keys to the account: under the keys of another account the
/// step would teach nothing and a later verify under the right keys would
/// absorb the change with no notice.
#[tokio::test]
async fn the_observation_exit_refuses_keys_of_another_account() {
    let scene = Scene::new();
    scene.baseline();
    let (own_list, added) = list_adding_a_device(&scene);
    let account_id = scene.account_id();
    let served = served_for(&account_id, own_list).await;
    let stranger_keys = keys_of(&other_account());

    let observed = served.observe_crypto(&scene.profile, &account_id, &stranger_keys);

    assert!(matches!(
        observed,
        Err(SdkError::ObservationOfAnotherAccount)
    ));
    assert!(!raised(&scene, added), "nothing was observed");
}
