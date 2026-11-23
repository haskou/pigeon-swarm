// SPDX-License-Identifier: AGPL-3.0-only
//! A device leaves its account on its own say-so (ADR 0027 sections 2.3 and
//! 2.4; card PS-804): the own-key revocation behind the gate for an active and
//! a standby device, the removed device that signs and sends nothing, and the
//! deletion of the profile, its T1 item included (card PS-963).

use crate::test_files;
use std::{
    future::Future,
    io,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use pigeon_core::account::Account;
use pigeon_crypto::{
    error::LocalProtectionError,
    factor::FactorError,
    identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_proof::PutSigner,
    registration_id::RegistrationId,
};
use pigeon_platform::{
    capability::Presence,
    clock::SystemClock,
    key_files::{
        KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, StagingPromotion, TargetRole,
    },
    keystore::{
        Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput,
        KeyLocator, KeyLossReason, NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason,
        test_opening::OpenedForTests,
    },
};
use pigeon_proto::{identity_records::NetworkId, mailbox_id::MailboxId};
use pigeon_store::key_files::{FileSystem, PlatformFiles, SupersededName};

use super::OwnExitError;
use crate::{
    ContactCard,
    directory::DirectoryClient,
    error::{SdkError, TransportError},
    linking::ListNode,
    mailbox_vault::MailboxVault,
    messenger::{Messenger, ProfileOpens, Receiver},
    port::{NodeConnector, OutboundNode, OwnMailboxNode},
    profile::{
        AuthorizationError, KeyStoreClass, ProfileError, UserAuthorization,
        devices::own_observation::tests::{Scene, device, key_larger_than, new_key},
    },
    revocation::RevocationError,
};

const OTHER_SEED: &[u8; 64] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

fn authorization(scene: &Scene) -> UserAuthorization {
    UserAuthorization::for_test(&scene.profile.stored_account().unwrap())
}

/// A scene whose own id is held by a larger key in a list the node serves:
/// the own key is standby in the join of that list and the kept one. The list
/// is version 2, above the kept version 1.
fn standby() -> (Scene, DeviceSet) {
    let scene = Scene::new();
    scene.baseline();
    let mut listed = DeviceSet::new();
    listed
        .add(scene.own_id(), key_larger_than(&scene.own_key()))
        .unwrap();
    (scene, listed)
}

/// A directory connection to a node that serves `bytes` as the account's list.
fn directory_serving(bytes: Vec<u8>) -> (DirectoryClient<ListNode>, ListNode) {
    let node = ListNode::serving(bytes);
    (DirectoryClient::new(node.clone()), node)
}

fn kept_list_bytes(scene: &Scene) -> Vec<u8> {
    scene
        .profile
        .published_records(&scene.account_id())
        .unwrap()
        .unwrap()
        .device_list_bytes()
        .to_vec()
}

fn revoked_own_key_in(scene: &Scene, bytes: &[u8]) -> bool {
    let list = VerifiedDeviceList::verify(bytes, &scene.keys(), None).unwrap();
    matches!(
        list.devices().status(&scene.own_key()),
        Some(DeviceStatus::Revoked(_))
    )
}

#[tokio::test]
async fn a_standby_device_publishes_the_revocation_of_its_own_key() {
    let (scene, listed) = standby();
    let (mut directory, node) = directory_serving(scene.list(2, &listed));

    let revoked = scene
        .profile
        .publish_own_key_revocation(authorization(&scene), &mut directory)
        .await
        .unwrap();

    assert!(revoked.published);
    assert_eq!(revoked.version, 3, "above the served version 2");
    let published = node.published();
    assert_eq!(published.len(), 1);
    assert!(revoked_own_key_in(&scene, &published[0]));
}

#[tokio::test]
async fn an_active_device_publishes_the_revocation_of_its_own_key_above_the_kept_version() {
    let scene = Scene::new();
    scene.baseline();
    let (mut directory, node) = directory_serving(kept_list_bytes(&scene));

    let revoked = scene
        .profile
        .publish_own_key_revocation(authorization(&scene), &mut directory)
        .await
        .unwrap();

    assert_eq!(revoked.version, 2, "the kept list is version 1");
    assert!(revoked_own_key_in(&scene, &node.published()[0]));
}

#[tokio::test]
async fn a_removed_device_publishes_no_revocation() {
    let scene = Scene::new();
    scene.baseline();
    let mut listed = scene.first_devices();
    listed.revoke(&scene.own_key()).unwrap();
    let (mut directory, node) = directory_serving(scene.list(2, &listed));

    let refused = scene
        .profile
        .publish_own_key_revocation(authorization(&scene), &mut directory)
        .await
        .err();

    assert!(matches!(
        refused,
        Some(OwnExitError::Refused(SdkError::OwnDeviceRemoved))
    ));
    assert_eq!(node.published(), Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn the_confirmation_of_another_account_publishes_no_own_key_revocation() {
    let (scene, listed) = standby();
    let (mut directory, node) = directory_serving(scene.list(2, &listed));
    let stranger = Account::for_device(
        crate::test_seed::from_provisioning(OTHER_SEED).unwrap(),
        scene.own_id(),
        RegistrationId::generate(),
    );

    let refused = scene
        .profile
        .publish_own_key_revocation(UserAuthorization::for_test(&stranger), &mut directory)
        .await
        .err();

    assert!(matches!(
        refused,
        Some(OwnExitError::Revocation(RevocationError::Authorization(
            AuthorizationError::ForAnotherDevice
        )))
    ));
    assert_eq!(node.requests(), Vec::new(), "nothing was fetched or sent");
}

#[test]
fn deleting_this_device_profile_removes_the_database_and_the_key_file() {
    let scene = Scene::new();
    scene.baseline();
    let authorization = authorization(&scene);
    let path = scene.path.clone();
    let key_file = path.with_extension("db.rootkey");
    assert!(path.exists() && key_file.exists());
    let Scene {
        profile, directory, ..
    } = scene;

    profile.delete_this_device_profile(authorization).unwrap();

    assert!(!path.exists(), "the database is gone");
    assert!(!key_file.exists(), "the key file is gone");
    drop(directory);
}

/// Card PS-865 finding E6, S4 of card PS-963: the deletion takes the locator of
/// every hardware kind too (here the stray locator of a T0 kind a crashed kind
/// change left), asks the store nothing for a profile with no T1 locator, and
/// leaves only the lock sidecar, which is never removed. A T1 locator that
/// names no item is kept: S3.
#[test]
fn deleting_this_device_profile_leaves_no_locator_and_only_the_lock_sidecar() {
    let scene = Scene::new();
    scene.baseline();
    let authorization = authorization(&scene);
    let path = scene.path.clone();
    test_files::write(path.with_extension("db.locator-01"), b"left by a crash").unwrap();
    let Scene {
        profile, directory, ..
    } = scene;

    profile.delete_this_device_profile(authorization).unwrap();

    let mut left: Vec<String> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["profile.db.lock"]);
}

/// Card PS-871: the temporaries a crash left beside the key file and a locator
/// hold sealed wraps, and the deletion takes them too.
#[test]
fn deleting_this_device_profile_leaves_no_temporary_and_only_the_lock_sidecar() {
    let scene = Scene::new();
    scene.baseline();
    let authorization = authorization(&scene);
    let path = scene.path.clone();
    for tail in ["db.rootkey.tmp", "db.rootkey.tmp-12", "db.locator-10.tmp-3"] {
        test_files::write(path.with_extension(tail), b"left by a crash").unwrap();
    }
    let Scene {
        profile, directory, ..
    } = scene;

    profile.delete_this_device_profile(authorization).unwrap();

    let mut left: Vec<String> = std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["profile.db.lock"]);
}

#[test]
fn deleting_with_the_confirmation_of_another_account_removes_nothing() {
    let scene = Scene::new();
    scene.baseline();
    let stranger = Account::for_device(
        crate::test_seed::from_provisioning(OTHER_SEED).unwrap(),
        scene.own_id(),
        RegistrationId::generate(),
    );
    let path = scene.path.clone();
    let Scene {
        profile, directory, ..
    } = scene;

    let refused = profile
        .delete_this_device_profile(UserAuthorization::for_test(&stranger))
        .err();

    assert!(matches!(refused, Some(OwnExitError::Revocation(_))));
    assert!(path.exists(), "the profile stays");
    drop(directory);
}

#[test]
fn a_device_that_was_removed_refuses_to_send_and_an_active_one_does_not() {
    let scene = Scene::new();
    scene.baseline();
    assert!(scene.profile.refuse_when_removed().is_ok());
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&scene.own_key()).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();

    assert!(matches!(
        scene.profile.refuse_when_removed(),
        Err(SdkError::OwnDeviceRemoved)
    ));
}

/// A connector that opens nothing: a send that reaches it was not refused.
struct NoConnections;

struct NoOwn;

struct NoOutbound;

impl OwnMailboxNode for NoOwn {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: crate::port::SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &pigeon_proto::mailbox_v1::MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

impl OutboundNode for NoOutbound {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: crate::port::PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

crate::port::impl_no_intro_queue!(NoOutbound);

impl NodeConnector for NoConnections {
    type Own = NoOwn;
    type Outbound = NoOutbound;

    fn connect_own(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<NoOwn, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn connect_outbound(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<NoOutbound, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

crate::port::impl_no_directory!(NoConnections);

#[tokio::test]
async fn a_messenger_over_the_profile_of_a_removed_device_sends_nothing() {
    let scene = Scene::new();
    scene.baseline();
    let clock = Arc::new(SystemClock);
    let network = NetworkId::new(b"public".to_vec()).unwrap();
    // The receiver exists before the removal: a removed device cannot publish an
    // inbox, but one that was running when its key was revoked still holds one.
    let mailbox = scene.profile.create(&network, clock.as_ref()).unwrap();
    let mut inbox = Receiver::from_parts(
        &scene.profile,
        Arc::new(scene.profile.device_account().unwrap()),
        (NoOwn, NoOutbound),
        Box::new(ProfileOpens::new(scene.profile.inbox(clock.clone()))),
        (mailbox, scene.profile.linking().clone()),
    );
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&scene.own_key()).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    let other = Account::from_seed_bytes(OTHER_SEED, RegistrationId::generate()).unwrap();
    let card = ContactCard::new(
        &other.account_id().unwrap(),
        &[format!(
            "/ip4/10.0.0.1/tcp/4001/p2p/{}",
            libp2p::PeerId::random()
        )],
    )
    .unwrap();
    let messenger = Messenger::new(NoConnections, &scene.profile, clock).unwrap();

    let sent = messenger.send(&mut inbox, &card, &network, b"hello").await;

    assert_eq!(sent.err(), Some(SdkError::OwnDeviceRemoved));
}

#[tokio::test]
async fn a_messenger_over_the_profile_of_a_removed_device_registers_no_inbox() {
    let scene = Scene::new();
    scene.remove_this_device();
    let clock = Arc::new(SystemClock);
    let messenger = Messenger::new(NoConnections, &scene.profile, clock).unwrap();
    let roles = crate::node_roles::NodeRoles::choose(&["/node".to_owned()]).unwrap();

    let published = messenger
        .publish_inbox(&NetworkId::new(b"public".to_vec()).unwrap(), &roles)
        .await;

    assert!(matches!(published, Err(SdkError::OwnDeviceRemoved)));
}

#[test]
fn a_removed_device_refuses_to_link_and_to_revoke_even_when_the_lists_still_list_it() {
    let scene = Scene::new();
    scene.remove_this_device();
    let account_id = scene.account_id();
    let first =
        VerifiedDeviceList::verify(&scene.list(1, &scene.first_devices()), &scene.keys(), None)
            .unwrap();

    assert_eq!(
        scene
            .profile
            .refuse_linking_unless_active(&account_id, &[&first]),
        Err(SdkError::OwnDeviceRemoved)
    );
    assert_eq!(
        scene
            .profile
            .refuse_revoking_unless_allowed(&account_id, &[&first], &new_key()),
        Err(SdkError::OwnDeviceRemoved)
    );
}

#[tokio::test]
async fn a_removed_device_publishes_no_revocation_of_its_own_key_even_when_the_lists_still_list_it()
{
    let scene = Scene::new();
    scene.remove_this_device();
    let (mut directory, node) = directory_serving(scene.list(2, &scene.first_devices()));

    let refused = scene
        .profile
        .publish_own_key_revocation(authorization(&scene), &mut directory)
        .await
        .err();

    assert!(matches!(
        refused,
        Some(OwnExitError::Refused(SdkError::OwnDeviceRemoved))
    ));
    assert_eq!(node.requests(), Vec::new(), "nothing was fetched or sent");
}

// ---- the T1 item goes with the profile (card PS-963, holder SL-HOLD-PS963-r2 5/7) ----

/// A scripted `os-keychain` store for the deletion: it stands in for the
/// credential store, never the real bus, answers `availability` and `removal`,
/// and counts its calls.
struct ScriptedStore {
    availability: Availability,
    removal: Result<Removal, FactorSourceError>,
    calls: AtomicUsize,
    removals: AtomicUsize,
}

impl ScriptedStore {
    const fn answering(
        availability: Availability,
        removal: Result<Removal, FactorSourceError>,
    ) -> Self {
        Self {
            availability,
            removal,
            calls: AtomicUsize::new(0),
            removals: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn removals(&self) -> usize {
        self.removals.load(Ordering::SeqCst)
    }

    fn call(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl OpenedForTests for ScriptedStore {}

impl FactorSource for ScriptedStore {
    fn kind(&self) -> FactorKind {
        self.call();
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        self.call();
        self.availability
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        self.call();
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        panic!("a deletion never prepares a name");
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("a deletion never creates an item");
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.call();
        self.removals.fetch_add(1, Ordering::SeqCst);
        self.removal
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        panic!("a deletion never reads a value");
    }
}

/// The real file system, except that the removal of the database file fails.
struct DatabaseStays;

impl FileSystem for DatabaseStays {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if target.role() == TargetRole::Database {
            return Err(io::Error::other("refused by the test"));
        }
        PlatformFiles.remove(target)
    }

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: KeyFileTarget<'lock>,
        prepared: PreparedLocator,
    ) -> Result<RecordedAttempt<'lock>, RecordAttemptError> {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(&self, target: KeyFileTarget<'_>, names: &[KeyLocator]) -> io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: KeyFileTarget<'_>,
        name: SupersededName,
    ) -> Result<(), RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        PlatformFiles.restrict_to_owner(path)
    }
}

/// The name of the T1 item of these tests: printable text, so an error or a
/// warning that showed it would be caught as text.
const T1_NAME: &[u8] = b"pigeon-swarm-t1:0123456789abcdef0123456789abcdef";

/// Leaves a canonical locator of kind `0x10` naming [`T1_NAME`] beside the
/// opened profile at `path` (holder 3/7 H6r: before card PS-959 the profile opens
/// only as T2, so the locator is planted after the open).
fn plant_a_t1_locator(path: &Path) {
    test_files::write(
        path.with_extension("db.locator-10"),
        [&[1, 0x10][..], T1_NAME].concat(),
    )
    .unwrap();
}

/// S1, mutant q30: a profile whose attempt list still holds an entry is not
/// deleted, through the public path, by the explicit arm `KeyStoreNotReady`:
/// every file stays and no store is asked (the pending check comes first).
#[test]
fn deleting_on_a_pending_list_returns_key_store_not_ready_and_leaves_every_file() {
    let scene = Scene::new();
    scene.baseline();
    let authorization = authorization(&scene);
    let path = scene.path.clone();
    let list = path.with_extension("db.t1-attempts");
    let pending = [&[1, 1, 1, 0, 24][..], &[7; 24]].concat();
    test_files::write(&list, &pending).unwrap();
    let Scene {
        profile, directory, ..
    } = scene;

    let refused = profile.delete_this_device_profile(authorization).err();

    assert!(
        matches!(refused, Some(OwnExitError::KeyStoreNotReady)),
        "{refused:?}"
    );
    assert!(path.exists(), "the database stays");
    assert!(
        path.with_extension("db.rootkey").exists(),
        "the key file stays"
    );
    assert_eq!(std::fs::read(&list).unwrap(), pending);
    drop(directory);
}

/// S2, mutant q31: once the files are gone, an item the store could not remove
/// is the explicit arm `KeyStoreItemKept`, and its name stays listed.
#[test]
fn deleting_when_the_item_stays_returns_key_store_item_kept() {
    let scene = Scene::new();
    scene.baseline();
    let authorization = authorization(&scene);
    let path = scene.path.clone();
    plant_a_t1_locator(&path);
    let store = ScriptedStore::answering(
        Availability::Absent,
        Err(FactorSourceError::Temporary(TemporaryReason::StoreLocked)),
    );
    let Scene {
        profile, directory, ..
    } = scene;

    let kept = profile
        .delete_this_device_profile_through(authorization, &PlatformFiles, &store)
        .err();

    assert!(
        matches!(kept, Some(OwnExitError::KeyStoreItemKept)),
        "{kept:?}"
    );
    assert_eq!(store.removals(), 1);
    assert!(!path.exists(), "the database is gone");
    assert!(!path.with_extension("db.rootkey").exists());
    assert!(!path.with_extension("db.locator-10").exists());
    assert!(
        path.with_extension("db.t1-attempts").exists(),
        "the name stays listed"
    );
    drop(directory);
}

/// S3: a T1 locator that names no usable item is kept, through the public path,
/// and the store is not asked (an unusable locator makes no call).
#[test]
fn deleting_with_an_unusable_t1_locator_returns_unusable_locator_kept() {
    let scene = Scene::new();
    scene.baseline();
    let authorization = authorization(&scene);
    let path = scene.path.clone();
    let locator = path.with_extension("db.locator-10");
    test_files::write(&locator, b"left by a crash").unwrap();
    let Scene {
        profile, directory, ..
    } = scene;

    let kept = profile.delete_this_device_profile(authorization).err();

    assert!(
        matches!(kept, Some(OwnExitError::UnusableLocatorKept)),
        "{kept:?}"
    );
    assert_eq!(std::fs::read(&locator).unwrap(), b"left by a crash");
    assert!(!path.exists());
    assert!(!path.with_extension("db.rootkey").exists());
    drop(directory);
}

/// S5: a file that cannot go before the key file is `FilesNotRemoved`: the key
/// file stays, so the profile still opens and a later deletion tries again.
#[test]
fn a_failed_file_removal_before_the_key_file_stays_files_not_removed() {
    let scene = Scene::new();
    scene.baseline();
    let authorization = authorization(&scene);
    let path = scene.path.clone();
    let store = ScriptedStore::answering(Availability::Present, Ok(Removal::Deleted));
    let Scene {
        profile, directory, ..
    } = scene;

    let refused = profile
        .delete_this_device_profile_through(authorization, &DatabaseStays, &store)
        .err();

    assert!(
        matches!(
            refused,
            Some(OwnExitError::FilesNotRemoved(io::ErrorKind::Other))
        ),
        "{refused:?}"
    );
    assert!(path.with_extension("db.rootkey").exists());
    assert_eq!(store.removals(), 0);
    drop(directory);
}

/// S6 (escape E14): the errors of a deletion name only their class: no byte, no
/// path, no number.
#[test]
fn the_errors_of_a_deletion_name_only_the_class() {
    for error in [
        OwnExitError::KeyStoreNotReady,
        OwnExitError::KeyStoreItemKept,
        OwnExitError::UnusableLocatorKept,
        OwnExitError::LocatorKept,
        OwnExitError::FilesNotRemoved(io::ErrorKind::PermissionDenied),
    ] {
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains('/'), "{text}");
            assert!(!text.chars().any(|c| c.is_ascii_digit()), "{text}");
            assert!(
                !text.contains(std::str::from_utf8(T1_NAME).unwrap()),
                "{text}"
            );
        }
    }
}

/// S7 (escape E8): the confirmation of another account refuses the deletion
/// before the store is asked anything, even its kind.
#[test]
fn deleting_with_the_confirmation_of_another_account_asks_the_source_nothing() {
    let scene = Scene::new();
    scene.baseline();
    let stranger = Account::for_device(
        crate::test_seed::from_provisioning(OTHER_SEED).unwrap(),
        scene.own_id(),
        RegistrationId::generate(),
    );
    let path = scene.path.clone();
    plant_a_t1_locator(&path);
    let store = ScriptedStore::answering(Availability::Present, Ok(Removal::Deleted));
    let Scene {
        profile, directory, ..
    } = scene;

    let refused = profile
        .delete_this_device_profile_through(
            UserAuthorization::for_test(&stranger),
            &PlatformFiles,
            &store,
        )
        .err();

    assert!(matches!(refused, Some(OwnExitError::Revocation(_))));
    assert_eq!(store.calls(), 0);
    assert!(path.exists(), "the profile stays");
    drop(directory);
}

#[tokio::test]
async fn a_removed_device_stops_the_poll_at_once() {
    let scene = Scene::new();
    scene.baseline();
    let clock = Arc::new(SystemClock);
    let network = NetworkId::new(b"public".to_vec()).unwrap();
    let mailbox = scene.profile.create(&network, clock.as_ref()).unwrap();
    // The mailbox read fails and is kept; the intro read then refuses the
    // removed device, which ends the poll with that error and not with the
    // transport error of the other source.
    let mut inbox = Receiver::from_parts(
        &scene.profile,
        Arc::new(scene.profile.device_account().unwrap()),
        (NoOwn, NoOutbound),
        Box::new(ProfileOpens::new(scene.profile.inbox(clock))),
        (mailbox, scene.profile.linking().clone()),
    );
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    devices.revoke(&scene.own_key()).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();

    let polled = inbox.poll().await;

    assert_eq!(polled.err(), Some(SdkError::OwnDeviceRemoved));
}

/// ADR 0008 section 2.3 rule 1: a store that is not ready or an item kept for
/// the next clean-up retries, a key the store lost is restore, and every other
/// failure of the exit names no key-store class. Kills: a row that moves to the
/// other class, a `Profile` error that loses its class, a file failure that
/// takes one.
#[test]
fn the_key_store_class_of_an_own_exit() {
    let lost = ProfileError::Protection(LocalProtectionError::Factor(FactorError::KeyLost(
        KeyLossReason::KeyRejected,
    )));
    let rows = [
        (
            OwnExitError::KeyStoreNotReady,
            Some(KeyStoreClass::Temporary),
        ),
        (
            OwnExitError::KeyStoreItemKept,
            Some(KeyStoreClass::Temporary),
        ),
        (OwnExitError::Profile(lost), Some(KeyStoreClass::KeyLost)),
        (
            OwnExitError::FilesNotRemoved(std::io::ErrorKind::PermissionDenied),
            None,
        ),
    ];
    for (error, class) in rows {
        assert_eq!(error.key_store_class(), class, "{error:?}");
    }
}
