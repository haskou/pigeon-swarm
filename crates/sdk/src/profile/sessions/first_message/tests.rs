// SPDX-License-Identifier: AGPL-3.0-only
//! A first message to a real profile: a `SQLCipher` file,
//! Argon2id at its production cost, real libsignal sessions, real signed
//! records and prekey batches. The only doubles are the hooks that make another
//! handle write in the gap between reading a record and replacing it.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::profile::environment::ProfileEnvironment;
use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    base_key_list::AccountBaseKeyCap,
    envelope::Envelope,
    error::CoreError,
    message_requests::RequestCap,
    outbound::{OutboundConversation, SendingDevice},
    payload::{OutgoingPayload, SizeClass},
    registration::{
        FIRST_VERSION, FirstRecords, PublicationRoom, network_ids, test_support::first_batch,
    },
};
use pigeon_crypto::{
    account::{AccountId, claim::ClaimedPqKeyHash},
    device::DeviceId,
    device_auth::DeviceAuthKey,
    device_bundle::VerifiedDeviceBundle,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
    session::{binding::BindingError, seen_base_key::SeenBaseKey},
};
use pigeon_proto::directory::OneTimePrekey;

use super::*;
use crate::{
    contacts::StoredContact,
    error::{CoreCause, SdkError},
    hook_slot::{self, Armed, Hook, HookSlot},
};
use pigeon_store::error::StoreError;

mod attached_records;
mod commit_refusal;
mod contact_changed;
mod history;
mod refill;
mod replay;
mod sessions;

/// A hook of `before_commit`: it sees the base key the commit will store.
type CommitHook = Box<dyn FnMut(Option<&SeenBaseKey>)>;

thread_local! {
    /// What runs between reading the held record and replacing it (see
    /// `before_swap`); empty unless a test sets it.
    static BEFORE_SWAP: HookSlot<Hook> = const { hook_slot::empty() };
    /// What runs between reading a contact and storing the one the records make
    /// (see `before_contact_store`); empty unless a test sets it.
    static BEFORE_CONTACT_STORE: HookSlot<Hook> = const { hook_slot::empty() };
    /// What runs before a keep stores the contact (see `before_keep`); empty
    /// unless a test sets it.
    static BEFORE_KEEP: HookSlot<Hook> = const { hook_slot::empty() };
    /// What runs between the bind and the commit, with the base key the commit
    /// will store (see `before_commit`); empty unless a test sets it.
    static BEFORE_COMMIT: HookSlot<CommitHook> = const { hook_slot::empty() };
    /// The cap of message requests a test lowered (see `request_cap_override`); empty unless a
    /// test sets it, so a profile holds the full cap.
    static REQUEST_CAP: HookSlot<RequestCap> = const { hook_slot::empty() };
    /// The cap of the base-key lists a test lowered (see `base_key_cap_override`); empty unless
    /// a test sets it, so a profile holds the full cap.
    static BASE_KEY_CAP: HookSlot<AccountBaseKeyCap> = const { hook_slot::empty() };
}

/// Runs the hook of this test, if it set one (see [`hook_slot::run`]: a hook
/// that makes another handle open a blob reaches this function again and finds
/// none).
pub(super) fn run_before_swap_hook() {
    hook_slot::run(&BEFORE_SWAP, |hook| hook());
}

/// Runs the contact hook of this test, if it set one.
pub(super) fn run_before_contact_store_hook() {
    hook_slot::run(&BEFORE_CONTACT_STORE, |hook| hook());
}

/// Runs the keep hook of this test, if it set one.
pub(super) fn run_before_keep_hook() {
    hook_slot::run(&BEFORE_KEEP, |hook| hook());
}

/// Runs the commit hook of this test, if it set one.
pub(super) fn run_before_commit_hook(fresh_state: Option<&SeenBaseKey>) {
    hook_slot::run(&BEFORE_COMMIT, |hook| hook(fresh_state));
}

/// The lowered cap of message requests of this test, if it set one: the only way below
/// `REQUEST_CAP`, and never above it, because a [`RequestCap`] above it does not exist.
pub(super) fn request_cap_override() -> Option<RequestCap> {
    hook_slot::run(&REQUEST_CAP, |cap| *cap)
}

/// Lowers the cap of message requests to `requests` (at least 1, at most `REQUEST_CAP`) for this
/// test until the returned guard is dropped.
fn lower_request_cap(requests: usize) -> Armed<RequestCap> {
    let cap = RequestCap::lowered(requests).expect("a cap between 1 and the full cap");
    hook_slot::arm(&REQUEST_CAP, cap)
}

/// The lowered cap of the base-key lists of this test, if it set one: the only way below the
/// full cap, and never above it, because an [`AccountBaseKeyCap`] above it does not exist.
pub(super) fn base_key_cap_override() -> Option<AccountBaseKeyCap> {
    hook_slot::run(&BASE_KEY_CAP, |cap| *cap)
}

/// Lowers the cap of the base-key lists to `keys` (at least 1, at most the full cap) for this
/// test until the returned guard is dropped.
fn lower_base_key_cap(keys: usize) -> Armed<AccountBaseKeyCap> {
    let cap = AccountBaseKeyCap::lowered(keys).expect("a cap between 1 and the full cap");
    hook_slot::arm(&BASE_KEY_CAP, cap)
}

/// Sets the `before_commit` hook of this test until the returned guard is
/// dropped.
fn set_before_commit(hook: impl FnMut(Option<&SeenBaseKey>) + 'static) -> Armed<CommitHook> {
    hook_slot::arm(&BEFORE_COMMIT, Box::new(hook))
}

/// Sets the `before_keep` hook of this test until the returned guard is dropped.
fn set_before_keep(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_KEEP, Box::new(hook))
}

/// Sets the `before_swap` hook of this test until the returned guard is dropped.
fn set_before_swap(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_SWAP, Box::new(hook))
}

/// Sets the `before_contact_store` hook of this test until the returned guard is
/// dropped.
fn set_before_contact_store(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_CONTACT_STORE, Box::new(hook))
}

fn contact_store_hook_is_set() -> bool {
    hook_slot::is_armed(&BEFORE_CONTACT_STORE)
}

#[test]
fn the_contact_store_hook_is_cleared_when_its_scope_panics() {
    let outcome = std::panic::catch_unwind(|| {
        let _hook = set_before_contact_store(|| {});
        assert!(contact_store_hook_is_set(), "the guard holds a hook");
        // Unwinds without a message: the scope ends by a panic.
        std::panic::resume_unwind(Box::new("a panic inside the guarded scope"));
    });
    assert!(outcome.is_err(), "the scope panicked");
    assert!(
        !contact_store_hook_is_set(),
        "the guard cleared the hook while unwinding"
    );
}

#[test]
fn the_contact_store_hook_is_cleared_when_its_scope_ends() {
    {
        let _hook = set_before_contact_store(|| {});
        assert!(contact_store_hook_is_set());
    }
    assert!(!contact_store_hook_is_set());
}

const PASSWORD: &str = "first message test password";
const NODE_PEER_ID: &[u8] = b"a node peer id";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

/// A seed of 64 characters of `[0-9a-z]` made from `word`.
fn seed_of(word: &str) -> Vec<u8> {
    word.bytes().cycle().take(64).collect()
}

/// A device with its records verified the way a sender verifies them.
struct Device {
    account: Account,
    remote: RemoteDevice,
    bundle: VerifiedDeviceBundle,
    doc_bytes: Vec<u8>,
    list_bytes: Vec<u8>,
    own_list: VerifiedDeviceList,
}

fn verified_device(account: Account, records: &FirstRecords) -> Device {
    let doc = VerifiedIdentityDoc::verify(
        &records.identity_doc,
        &account.account_id().unwrap(),
        None,
        None,
    )
    .unwrap();
    let own_list = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
    let remote = own_list.active_device(account.device_id()).unwrap();
    let bundle = VerifiedDeviceBundle::verify(&records.device_bundle, doc.keys(), &remote).unwrap();
    Device {
        account,
        remote,
        bundle,
        doc_bytes: records.identity_doc.clone(),
        list_bytes: records.device_list.clone(),
        own_list,
    }
}

/// A sender: a device with a device key of its own, which signs the bindings of
/// its first messages and is listed in the records it attaches.
struct Sender {
    device: Device,
    key: DeviceAuthKey,
}

fn sender(word: &str) -> Sender {
    sender_as_device(word, 1)
}

/// A sender that is the device `device_id` of its account.
fn sender_as_device(word: &str, device_id: u8) -> Sender {
    let account = Account::for_device(
        crate::test_support::seed::from_provisioning(&seed_of(word)).unwrap(),
        DeviceId::new(device_id).unwrap(),
        RegistrationId::generate(),
    );
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let records = crate::test_support::signing::first_records(
        &account,
        &key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    Sender {
        device: verified_device(account, &records),
        key,
    }
}

impl Sender {
    fn account_id(&self) -> AccountId {
        self.device.account.account_id().unwrap()
    }

    fn sending(&self) -> SendingDevice<'_> {
        SendingDevice::new(
            &self.key,
            &self.device.own_list,
            &self.device.doc_bytes,
            &self.device.list_bytes,
        )
        .unwrap()
    }

    /// Seals `text` under a fresh message id, as every text of the product has its own.
    fn seal(&self, conversation: &mut OutboundConversation, text: &[u8]) -> Vec<u8> {
        self.seal_with_id(conversation, text, &pigeon_core::outbox::MessageId::fresh())
    }

    /// Seals `text` as the copy `id`: two seals of one id are two ciphertexts of one message.
    fn seal_with_id(
        &self,
        conversation: &mut OutboundConversation,
        text: &[u8],
        id: &pigeon_core::outbox::MessageId,
    ) -> Vec<u8> {
        conversation
            .seal_from_device(
                &OutgoingPayload::text(text, id, crate::test_network::SENT_MS),
                SizeClass::MailboxPut,
                &self.sending(),
            )
            .unwrap()
    }
}

/// The receiver: a real profile that holds the private prekeys of `batch_size`
/// published one-time prekeys.
struct Receiver {
    directory: tempfile::TempDir,
    seed: Vec<u8>,
    profile: Profile,
    device: Device,
    one_time_prekeys: Vec<OneTimePrekey>,
}

impl Receiver {
    fn database_path(&self) -> PathBuf {
        self.directory.path().join("profile.db")
    }

    /// The profile opened again from disk, the way the next run does. The
    /// receiver's own profile may still be open, so this handle plays another
    /// process on the file and skips the single-open lock.
    fn restarted(&self) -> Profile {
        Profile::sharing_the_file(|| {
            Profile::open_or_create(&self.database_path(), PASSWORD.as_bytes(), &self.seed)
        })
        .unwrap()
    }

    fn held_ids(&self) -> Vec<u32> {
        self.restarted().held_one_time_prekey_ids().unwrap()
    }

    /// The ids of the published batch, in the order the node hands them out.
    fn published_ids(&self) -> Vec<u32> {
        self.one_time_prekeys
            .iter()
            .map(|prekey| prekey.id)
            .collect()
    }

    /// A first message from `from` that names the one-time prekey at `index`
    /// of the published batch.
    fn first_message_from(&self, from: &Sender, index: usize, text: &[u8]) -> Vec<u8> {
        from.seal(&mut self.conversation(from, index), text)
    }

    fn conversation(&self, from: &Sender, index: usize) -> OutboundConversation {
        OutboundConversation::start_to_device(
            &from.device.account,
            &self.device.remote,
            &self.device.bundle,
            self.one_time_prekeys.get(index),
            clock(),
        )
        .unwrap()
    }

    /// The contact the profile stored for `sender`, if any.
    fn contact_of(&self, sender: &Sender) -> Option<StoredContact> {
        self.profile.contact_crypto(&sender.account_id()).unwrap()
    }
}

fn receiver(batch_size: usize) -> Receiver {
    receiver_as_device(batch_size, 1)
}

/// A receiver whose profile is the device `device_id` of its account.
fn receiver_as_device(batch_size: usize, device_id: u8) -> Receiver {
    receiver_in(batch_size, device_id, &ProfileEnvironment::for_open())
}

/// As [`receiver_as_device`], with the profile opened in `environment` (a test that moves the
/// wall clock of the profile). The ids of the batch are recorded as used, as every publication of
/// the product records them: a refill then never draws an id the receiver holds.
fn receiver_in(batch_size: usize, device_id: u8, environment: &ProfileEnvironment) -> Receiver {
    let seed = seed_of("receiver");
    let directory = tempfile::tempdir().unwrap();
    let profile = {
        Profile::open_or_create_as_device_in(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &seed,
            SdkDeviceId::from_crypto(DeviceId::new(device_id).unwrap()),
            environment,
        )
        .unwrap()
    };
    let account = profile.account(&seed).unwrap();
    let key = profile.device_key_for_test();
    let mut records = crate::test_support::signing::first_records(
        &account,
        key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let batch = first_batch(
        &account.batch_signer(key).unwrap(),
        &mut records.private_prekeys,
        NODE_PEER_ID,
        FIRST_VERSION,
        PublicationRoom::check(0, batch_size).unwrap(),
    )
    .unwrap();
    profile
        .keep_private_prekeys(&records.private_prekeys)
        .unwrap();
    let ids = batch.one_time_prekeys.iter().map(|prekey| prekey.id);
    let repeated = profile
        .used_prekey_ids()
        .unwrap()
        .record(&profile.database, ids)
        .unwrap();
    assert!(repeated.is_empty(), "a new profile has used no id");
    let device = verified_device(account, &records);
    Receiver {
        directory,
        seed,
        profile,
        device,
        one_time_prekeys: batch.one_time_prekeys,
    }
}

fn sorted(mut ids: Vec<u32>) -> Vec<u32> {
    ids.sort_unstable();
    ids
}

fn without(ids: &[u32], removed: &[u32]) -> Vec<u32> {
    ids.iter()
        .copied()
        .filter(|id| !removed.contains(id))
        .collect()
}

/// Re-encodes the one-time prekey id of the first-message wrapper in a framed
/// ciphertext (`tag 3 | version byte | protobuf`, field 1 is the id), the way
/// anyone who can write to the mailbox can: the id is not authenticated.
fn with_rewritten_prekey_id(blob: &[u8], new_id: u32) -> Vec<u8> {
    const TAG_PREKEY_MESSAGE: u8 = 3;
    const PREKEY_ID_FIELD_KEY: u8 = 0x08;
    const VARINT_MORE: u8 = 0x80;
    let envelope = Envelope::decode(blob).unwrap();
    let ciphertext = &envelope.ciphertext;
    assert_eq!(ciphertext[0], TAG_PREKEY_MESSAGE);
    assert_eq!(ciphertext[2], PREKEY_ID_FIELD_KEY);
    let old_varint_len = ciphertext[3..]
        .iter()
        .position(|byte| byte & VARINT_MORE == 0)
        .unwrap()
        + 1;
    let mut varint = Vec::new();
    let mut rest = new_id;
    loop {
        let low = (rest & 0x7F) as u8;
        rest >>= 7;
        if rest == 0 {
            varint.push(low);
            break;
        }
        varint.push(low | VARINT_MORE);
    }
    let mut rewritten = ciphertext[..3].to_vec();
    rewritten.extend_from_slice(&varint);
    rewritten.extend_from_slice(&ciphertext[3 + old_varint_len..]);
    let rewritten_id =
        pigeon_crypto::session::first_message_one_time_prekey_id(&rewritten).unwrap();
    assert_eq!(rewritten_id, Some(new_id));
    Envelope {
        ciphertext: rewritten,
        ..envelope
    }
    .encode()
}

#[test]
fn a_first_message_opens_with_the_prekeys_the_profile_holds() {
    let bob = receiver(3);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"hello bob");
    let mut inbox = bob.profile.inbox(clock());

    let plaintext = inbox.read(&bob.device.account, &first).unwrap();

    assert_eq!(plaintext.as_slice(), b"hello bob");
}

#[test]
fn a_device_with_id_two_receives_a_first_message_from_a_contact() {
    let bob = receiver_as_device(3, 2);
    let alice = sender("alice");
    assert_eq!(
        bob.profile.device_id(),
        SdkDeviceId::from_crypto(DeviceId::new(2).unwrap())
    );
    let first = bob.first_message_from(&alice, 0, b"hello device two");
    let mut inbox = bob.profile.inbox(clock());

    let plaintext = inbox.read(&bob.device.account, &first).unwrap();

    assert_eq!(plaintext.as_slice(), b"hello device two");
}

#[test]
fn a_device_with_id_two_spends_its_one_time_prekey_from_the_record_it_holds() {
    let bob = receiver_as_device(3, 2);
    let alice = sender("alice");
    let published = bob.published_ids();
    let first = bob.first_message_from(&alice, 1, b"hello");

    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();

    assert_eq!(
        sorted(bob.held_ids()),
        sorted(without(&published, &[published[1]]))
    );
}

#[test]
fn a_device_with_id_two_sends_a_first_message_that_a_contact_receives() {
    let bob = receiver(3);
    let alice = sender_as_device("alice", 2);
    assert_eq!(alice.device.account.device_id(), DeviceId::new(2).unwrap());
    let first = bob.first_message_from(&alice, 0, b"from device two");
    let mut inbox = bob.profile.inbox(clock());

    let plaintext = inbox.read(&bob.device.account, &first).unwrap();

    assert_eq!(plaintext.as_slice(), b"from device two");
    let contact = bob.contact_of(&alice).unwrap();
    assert!(
        contact
            .device_list_crypto()
            .active_device(DeviceId::new(2).unwrap())
            .is_some()
    );
}

#[test]
fn a_device_with_id_two_receives_from_a_contact_that_is_also_device_two() {
    let bob = receiver_as_device(3, 2);
    let alice = sender_as_device("alice", 2);
    let first = bob.first_message_from(&alice, 0, b"two to two");
    let mut inbox = bob.profile.inbox(clock());

    let plaintext = inbox.read(&bob.device.account, &first).unwrap();

    assert_eq!(plaintext.as_slice(), b"two to two");
}

#[test]
fn the_spent_one_time_prekey_leaves_the_stored_record_and_the_others_stay() {
    let bob = receiver(3);
    let alice = sender("alice");
    let published = bob.published_ids();
    assert_eq!(sorted(bob.held_ids()), sorted(published.clone()));
    let first = bob.first_message_from(&alice, 0, b"hello");

    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();

    assert_eq!(
        sorted(bob.held_ids()),
        sorted(without(&published, &published[..1]))
    );
}

#[test]
fn a_spent_prekey_cannot_be_spent_again_after_a_restart() {
    let bob = receiver(3);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"once");
    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();

    let restarted = bob.restarted();
    let replay = restarted.inbox(clock()).read(&bob.device.account, &first);

    assert!(matches!(
        replay,
        Err(ReceiveError::Core(CoreCause(CoreError::Crypto(_))))
    ));
    assert_eq!(bob.held_ids().len(), 2);
}

#[test]
fn a_second_sender_naming_the_spent_prekey_is_refused_in_the_run_and_after_a_restart() {
    let bob = receiver(3);
    let (alice, carol) = (sender("alice"), sender("carol"));
    let from_alice = bob.first_message_from(&alice, 0, b"from alice");
    let from_carol = bob.first_message_from(&carol, 0, b"from carol");
    let mut inbox = bob.profile.inbox(clock());
    inbox.read(&bob.device.account, &from_alice).unwrap();

    let same_run = inbox.read(&bob.device.account, &from_carol);
    let restarted = bob.restarted();
    let after_restart = restarted
        .inbox(clock())
        .read(&bob.device.account, &from_carol);

    assert!(matches!(
        same_run,
        Err(ReceiveError::Core(CoreCause(CoreError::Crypto(_))))
    ));
    assert!(matches!(
        after_restart,
        Err(ReceiveError::Core(CoreCause(CoreError::Crypto(_))))
    ));
    assert_eq!(bob.held_ids().len(), 2);
    assert!(
        bob.contact_of(&carol).is_none(),
        "a refused sender is no contact"
    );
}

/// The inbox is built while the prekey is held and another handle spends it in
/// the gap before the commit: the open is refused, no plaintext is handed out.
/// (A prekey spent before the inbox is built fails earlier, in libsignal: the
/// inbox is built again for every blob that starts a session.)
#[test]
fn a_prekey_another_handle_spends_before_the_commit_hands_out_no_plaintext() {
    let bob = receiver(3);
    let (alice, carol, dave) = (sender("alice"), sender("carol"), sender("dave"));
    let from_dave = bob.first_message_from(&dave, 1, b"from dave");
    let from_alice = bob.first_message_from(&alice, 0, b"from alice");
    let from_carol = bob.first_message_from(&carol, 0, b"from carol");
    let mut inbox = bob.profile.inbox(clock());
    inbox.read(&bob.device.account, &from_dave).unwrap();
    let other = bob.restarted();
    let other_account = other.account(&bob.seed).unwrap();
    let mut fired = false;
    let _hook = set_before_commit(move |_| {
        if !std::mem::replace(&mut fired, true) {
            other
                .inbox(clock())
                .read(&other_account, &from_alice)
                .unwrap();
        }
    });

    let result = inbox.read(&bob.device.account, &from_carol);

    assert!(matches!(result, Err(ReceiveError::PrekeyAlreadySpent)));
    let published = bob.published_ids();
    assert_eq!(sorted(bob.held_ids()), sorted(vec![published[2]]));
}

#[test]
fn message_two_with_a_rewritten_wrapper_id_burns_no_other_prekey() {
    let bob = receiver(3);
    let alice = sender("alice");
    let published = bob.published_ids();
    let mut conversation = bob.conversation(&alice, 0);
    let first = alice.seal(&mut conversation, b"first");
    let second = alice.seal(&mut conversation, b"second");
    let rewritten = with_rewritten_prekey_id(&second, published[1]);
    let mut inbox = bob.profile.inbox(clock());
    inbox.read(&bob.device.account, &first).unwrap();
    let held_after_first = sorted(bob.held_ids());

    // Message two is session-starting too: it binds again, as a held contact's.
    let plaintext = inbox.read(&bob.device.account, &rewritten).unwrap();

    assert_eq!(plaintext.as_slice(), b"second");
    assert_eq!(sorted(bob.held_ids()), held_after_first);
    assert!(held_after_first.contains(&published[1]));
}

#[test]
fn a_fresh_first_message_with_a_rewritten_id_is_refused_and_burns_nothing() {
    let bob = receiver(3);
    let alice = sender("alice");
    let published = bob.published_ids();
    let first = bob.first_message_from(&alice, 0, b"first");
    let rewritten = with_rewritten_prekey_id(&first, published[1]);
    let mut inbox = bob.profile.inbox(clock());

    let refused = inbox.read(&bob.device.account, &rewritten);

    assert!(matches!(
        refused,
        Err(ReceiveError::Core(CoreCause(CoreError::Crypto(_))))
    ));
    assert_eq!(sorted(bob.held_ids()), sorted(published));
    assert!(bob.contact_of(&alice).is_none());
    let opened = inbox.read(&bob.device.account, &first).unwrap();
    assert_eq!(opened.as_slice(), b"first");
}

#[test]
fn a_blob_that_does_not_open_changes_no_record_and_keeps_other_sessions() {
    let bob = receiver(3);
    let (alice, mallory) = (sender("alice"), sender("mallory"));
    let published = bob.published_ids();
    let mut conversation = bob.conversation(&alice, 0);
    let first = alice.seal(&mut conversation, b"first");
    let second = alice.seal(&mut conversation, b"second");
    let mut garbled = bob.first_message_from(&mallory, 1, b"garbled");
    let last = garbled.len() - 1;
    garbled[last] ^= 0x01;
    let mut inbox = bob.profile.inbox(clock());
    inbox.read(&bob.device.account, &first).unwrap();
    let held_after_first = sorted(bob.held_ids());

    let refused = inbox.read(&bob.device.account, &garbled);

    assert!(matches!(refused, Err(ReceiveError::Core(_))));
    assert_eq!(sorted(bob.held_ids()), held_after_first);
    assert!(held_after_first.contains(&published[1]));
    assert!(bob.contact_of(&mallory).is_none());
    // Alice's session survived the garbage.
    let opened = inbox.read(&bob.device.account, &second).unwrap();
    assert_eq!(opened.as_slice(), b"second");
}

#[test]
fn a_profile_without_private_prekeys_refuses_a_first_message() {
    let directory = tempfile::tempdir().unwrap();
    let seed = seed_of("receiver");
    let profile = {
        Profile::open_or_create(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &seed,
        )
        .unwrap()
    };
    let account = Account::from_seed_bytes(&seed, profile.signer().registration_id()).unwrap();
    let alice = sender("alice");
    let first = alice.seal(
        &mut OutboundConversation::start_to_device(
            &alice.device.account,
            &alice.device.remote,
            &alice.device.bundle,
            None,
            clock(),
        )
        .unwrap(),
        b"to nobody",
    );
    let mut inbox = profile.inbox(clock());

    let result = inbox.read(&account, &first);

    assert!(matches!(result, Err(ReceiveError::NoHeldPrekeys)));
}

/// Removes the last one-time prekey of the stored record through another
/// handle, the way a concurrent refill or spend changes it.
fn other_handle_removes_the_last_id(other: &Profile) {
    let mut held = other
        .vault
        .sealed_prekeys(
            &other.database,
            other.signer.registration_id(),
            other.device_id,
        )
        .unwrap()
        .unwrap();
    let last = *held.prekeys.one_time_prekey_ids().last().unwrap();
    assert!(held.prekeys.remove_one_time_prekey(last));
    other
        .vault
        .replace_prekeys(
            &other.database,
            other.signer.registration_id(),
            other.device_id,
            &held.sealed,
            &held.prekeys,
        )
        .unwrap();
}

#[test]
fn a_lost_swap_retries_from_the_record_that_won_and_loses_no_key() {
    let bob = receiver(4);
    let alice = sender("alice");
    let published = bob.published_ids();
    let first = bob.first_message_from(&alice, 0, b"first");
    let other = bob.restarted();
    let mut fired = false;
    let mut inbox = bob.profile.inbox(clock());
    let _hook = set_before_swap(move || {
        if !fired {
            fired = true;
            other_handle_removes_the_last_id(&other);
        }
    });

    let plaintext = inbox.read(&bob.device.account, &first).unwrap();

    assert_eq!(plaintext.as_slice(), b"first");
    // The spent first one and the one the other handle removed are gone; the
    // other handle's write was not overwritten.
    let expected = without(&published, &[published[0], published[3]]);
    assert_eq!(sorted(bob.held_ids()), sorted(expected));
}

#[test]
fn a_swap_that_keeps_losing_hands_out_no_plaintext_and_keeps_the_prekey() {
    let bob = receiver(5);
    let alice = sender("alice");
    let published = bob.published_ids();
    let first = bob.first_message_from(&alice, 0, b"first");
    let other = bob.restarted();
    let mut inbox = bob.profile.inbox(clock());
    let _hook = set_before_swap(move || other_handle_removes_the_last_id(&other));

    let result = inbox.read(&bob.device.account, &first);

    assert!(matches!(result, Err(ReceiveError::Contended)));
    let held = bob.held_ids();
    assert!(held.contains(&published[0]));
    assert_eq!(held.len(), 5 - SWAP_ROUNDS);
    // The transaction rolled back with the lost prekey swap: the contact the
    // records made was not stored either (nothing of the open is left).
    assert!(bob.contact_of(&alice).is_none());
}

#[test]
fn a_swap_lost_to_a_handle_that_spent_the_same_id_for_the_same_blob_hands_out_no_plaintext() {
    let bob = receiver(4);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"first");
    let winner = bob.restarted();
    let winner_account = winner.account(&bob.seed).unwrap();
    let winning_blob = first.clone();
    let mut fired = false;
    let mut inbox = bob.profile.inbox(clock());
    // The winner opens the very blob the loser is opening, between the loser's
    // read of the held record and its swap: it spends the same id.
    let _hook = set_before_swap(move || {
        if !fired {
            fired = true;
            let opened = winner.inbox(clock()).read(&winner_account, &winning_blob);
            assert_eq!(opened.unwrap().as_slice(), b"first");
        }
    });

    let result = inbox.read(&bob.device.account, &first);

    // The retry starts from the record the winner wrote, in which the id is
    // gone, so the blob does not open: an error of the core, not a plaintext.
    assert!(matches!(result, Err(ReceiveError::Core(_))));
    assert!(!bob.held_ids().contains(&bob.published_ids()[0]));
    assert_eq!(bob.held_ids().len(), 3);
}

// The contact, the records and the binding.

#[test]
fn a_first_message_stores_its_sender_as_a_contact_from_the_records_it_carries() {
    let bob = receiver(3);
    let alice = sender("alice");
    assert!(bob.contact_of(&alice).is_none());
    let first = bob.first_message_from(&alice, 0, b"hello");

    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();

    let contact = bob.contact_of(&alice).expect("stored with the message");
    assert_eq!(contact.identity_doc_crypto().version(), FIRST_VERSION);
    assert_eq!(contact.device_list_crypto().version(), FIRST_VERSION);
    assert_eq!(
        contact
            .device_list_crypto()
            .active_device(alice.device.remote.device_id()),
        Some(alice.device.remote)
    );
    // Stored for good: a restart reads the same contact.
    assert!(
        bob.restarted()
            .contact_crypto(&alice.account_id())
            .unwrap()
            .is_some()
    );
}

#[test]
fn the_contact_and_the_spent_prekey_are_stored_together_before_the_plaintext_is_handed_out() {
    let bob = receiver(3);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"hello");
    let alice_id = alice.account_id();
    let published = bob.published_ids();
    let observer = bob.restarted();
    let seen_at_the_swap = std::rc::Rc::new(std::cell::RefCell::new(None));
    let seen = std::rc::Rc::clone(&seen_at_the_swap);
    // At the moment of the swap neither record is stored yet: both are written
    // by the one transaction that follows, and the plaintext has not left.
    let _hook = set_before_swap(move || {
        *seen.borrow_mut() = Some((
            observer.contact_crypto(&alice_id).unwrap().is_some(),
            observer.held_one_time_prekey_ids().unwrap().len(),
        ));
    });

    let plaintext = bob
        .profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();

    assert_eq!(plaintext.as_slice(), b"hello");
    assert_eq!(*seen_at_the_swap.borrow(), Some((false, published.len())));
    // After the open both are stored.
    assert!(bob.contact_of(&alice).is_some());
    assert_eq!(bob.held_ids().len(), published.len() - 1);
}

#[test]
fn a_prekey_message_from_a_held_contact_goes_through_the_binding_again() {
    let bob = receiver(3);
    let alice = sender("alice");
    let mut conversation = bob.conversation(&alice, 0);
    let first = alice.seal(&mut conversation, b"first");
    let second = alice.seal(&mut conversation, b"second");
    let mut inbox = bob.profile.inbox(clock());
    inbox.read(&bob.device.account, &first).unwrap();
    assert!(bob.contact_of(&alice).is_some());

    let plaintext = inbox.read(&bob.device.account, &second).unwrap();

    assert_eq!(plaintext.as_slice(), b"second");
}

#[test]
fn a_prekey_message_from_a_held_contact_with_a_binding_of_another_key_is_refused() {
    let bob = receiver(3);
    let alice = sender("alice");
    // The same account on the same device id under another device key: what a
    // revoked earlier holder, or a sibling that claims the id, can sign.
    let impostor = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"first");
    let mut inbox = bob.profile.inbox(clock());
    inbox.read(&bob.device.account, &first).unwrap();
    let held_ids = bob.held_ids();
    let from_impostor = bob.first_message_from(&impostor, 1, b"from the other key");

    let refused = inbox.read(&bob.device.account, &from_impostor);

    // The impostor's records are a fork of the held ones (both signed for
    // version 1, other bytes): the message is refused before it binds. The
    // fork of the `IdentityDoc` is the equivocation; the list, which teaches
    // nothing, has no error that outranks it.
    assert!(matches!(
        refused,
        Err(ReceiveError::Records(SdkError::PeerEquivocation {
            kind: crate::identifiers::RecordKind::IdentityDoc
        }))
    ));
    assert_eq!(sorted(bob.held_ids()), sorted(held_ids));
}

/// The `DeviceList` version 2 of the account behind `alice`, in which the key
/// of `alice` is revoked and `new_key` holds the same device id.
fn list_after_the_id_was_reused(alice: &Sender, new_key: &DeviceAuthKey) -> Vec<u8> {
    let identity = alice.device.account.identity().unwrap();
    let identity_pq = alice.device.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(
            alice.device.account.device_id(),
            alice.key.public_key().unwrap(),
        )
        .unwrap();
    devices.revoke(&alice.key.public_key().unwrap()).unwrap();
    devices
        .add(
            alice.device.account.device_id(),
            new_key.public_key().unwrap(),
        )
        .unwrap();
    crate::test_support::signing::device_list(&signer, FIRST_VERSION + 1, &devices).unwrap()
}

#[test]
fn a_first_message_from_the_revoked_holder_of_a_reused_id_is_refused_and_stores_nothing() {
    let bob = receiver(3);
    let old_alice = sender("alice");
    let new_key = DeviceAuthKey::generate_for_tests().unwrap();
    let version_two = list_after_the_id_was_reused(&old_alice, &new_key);
    // Bob already learned the reuse: the contact holds version 2.
    bob.profile
        .accept_contact_crypto(
            &old_alice.account_id(),
            &old_alice.device.doc_bytes,
            &version_two,
        )
        .unwrap();
    let held_before = bob.contact_of(&old_alice).unwrap();
    let published = bob.published_ids();
    // The revoked holder seals with its own key and attaches its own, older,
    // records: the sender's view is stale, and the held list decides.
    let first = bob.first_message_from(&old_alice, 0, b"from the revoked holder");
    let mut inbox = bob.profile.inbox(clock());

    let refused = inbox.read(&bob.device.account, &first);

    assert!(matches!(
        refused,
        Err(ReceiveError::Core(CoreCause(CoreError::Binding(
            BindingError::Invalid
        ))))
    ));
    assert_eq!(sorted(bob.held_ids()), sorted(published));
    let after = bob.contact_of(&old_alice).unwrap();
    assert_eq!(
        after.device_list_crypto().version(),
        held_before.device_list_crypto().version()
    );
}

#[test]
fn a_first_message_whose_records_are_older_than_the_held_ones_binds_to_the_held_holder() {
    let bob = receiver(3);
    let alice = sender("alice");
    // Another device of the account published version 2 and added device 2;
    // this device still attaches version 1.
    let identity = alice.device.account.identity().unwrap();
    let identity_pq = alice.device.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(
            alice.device.account.device_id(),
            alice.key.public_key().unwrap(),
        )
        .unwrap();
    devices
        .add(
            pigeon_crypto::device::DeviceId::new(2).unwrap(),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    let version_two =
        crate::test_support::signing::device_list(&signer, FIRST_VERSION + 1, &devices).unwrap();
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.device.doc_bytes, &version_two)
        .unwrap();
    let first = bob.first_message_from(&alice, 0, b"from a stale view");
    let mut inbox = bob.profile.inbox(clock());

    let plaintext = inbox.read(&bob.device.account, &first).unwrap();

    assert_eq!(plaintext.as_slice(), b"from a stale view");
    // The held version 2 stayed; the stale list taught nothing.
    assert_eq!(
        bob.contact_of(&alice)
            .unwrap()
            .device_list_crypto()
            .version(),
        FIRST_VERSION + 1
    );
}

#[test]
fn a_sender_with_no_active_device_in_the_list_in_effect_is_refused() {
    let bob = receiver(3);
    let alice = sender("alice");
    // Bob's held list revokes Alice's only device at version 2 and lists no
    // other holder of the id.
    let identity = alice.device.account.identity().unwrap();
    let identity_pq = alice.device.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(
            alice.device.account.device_id(),
            alice.key.public_key().unwrap(),
        )
        .unwrap();
    devices.revoke(&alice.key.public_key().unwrap()).unwrap();
    let version_two =
        crate::test_support::signing::device_list(&signer, FIRST_VERSION + 1, &devices).unwrap();
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.device.doc_bytes, &version_two)
        .unwrap();
    let published = bob.published_ids();
    let first = bob.first_message_from(&alice, 0, b"from a revoked device");
    let mut inbox = bob.profile.inbox(clock());

    let refused = inbox.read(&bob.device.account, &first);

    assert!(matches!(refused, Err(ReceiveError::NoActiveHolder)));
    assert_eq!(sorted(bob.held_ids()), sorted(published));
}

#[test]
fn another_handle_writing_the_contact_in_between_makes_the_open_decide_again() {
    let bob = receiver(3);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"first");
    let other = bob.restarted();
    let alice_id = alice.account_id();
    let (doc, list) = (
        alice.device.doc_bytes.clone(),
        alice.device.list_bytes.clone(),
    );
    let mut fired = false;
    let _hook = set_before_contact_store(move || {
        if !fired {
            fired = true;
            other.accept_contact_crypto(&alice_id, &doc, &list).unwrap();
        }
    });

    let plaintext = bob
        .profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();

    // The second round read the contact the other handle wrote, found the same
    // records and stored nothing new; the message opened.
    assert_eq!(plaintext.as_slice(), b"first");
    assert!(bob.contact_of(&alice).is_some());
    // The lost round spent no prekey: only the one the open used is gone.
    assert_eq!(
        sorted(bob.held_ids()),
        sorted(without(&bob.published_ids(), &bob.published_ids()[..1]))
    );
}

#[test]
fn a_blob_that_parses_as_neither_kind_of_message_is_refused_before_any_contact_is_read() {
    let bob = receiver(3);
    let alice = sender("alice");
    let keys = alice.device.account.keys().unwrap();
    let envelope = Envelope {
        sender_identity: *keys.identity_public_key(),
        sender_claim: ClaimedPqKeyHash::from_bytes(*keys.pq_key_hash().as_bytes()),
        sender_device: alice.device.account.device_id(),
        ciphertext: vec![2, 0, 0, 0],
    }
    .encode();
    let mut inbox = bob.profile.inbox(clock());

    let result = inbox.read(&bob.device.account, &envelope);

    // A tag-2 message does not parse as a session message: the core refuses it
    // before any contact is looked up.
    assert!(matches!(result, Err(ReceiveError::Core(_))));
}

#[test]
fn a_list_that_forks_the_held_one_and_revokes_the_senders_key_refuses_the_message_and_stores_the_revocation()
 {
    let bob = receiver(3);
    let mut alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"first");
    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();
    let held_before = bob.contact_of(&alice).unwrap();
    // The account signed another list for the version Bob holds, in which the
    // key of this very device is revoked. The device attaches it all the same.
    let identity = alice.device.account.identity().unwrap();
    let identity_pq = alice.device.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let mut devices = DeviceSet::new();
    let key = alice.key.public_key().unwrap();
    devices.add(alice.device.account.device_id(), key).unwrap();
    devices.revoke(&key).unwrap();
    alice.device.list_bytes =
        crate::test_support::signing::device_list(&signer, FIRST_VERSION, &devices).unwrap();
    let published = sorted(bob.held_ids());
    let second = bob.first_message_from(&alice, 1, b"second");

    let refused = bob
        .profile
        .inbox(clock())
        .read(&bob.device.account, &second);

    assert!(matches!(
        refused,
        Err(ReceiveError::Records(SdkError::PeerEquivocation { .. }))
    ));
    assert_eq!(sorted(bob.held_ids()), published, "no prekey spent");
    let after = bob.contact_of(&alice).unwrap();
    let device_id = alice.device.remote.device_id();
    assert!(
        held_before
            .device_list_crypto()
            .active_device(device_id)
            .is_some()
    );
    assert_eq!(
        after.device_list_crypto().active_device(device_id),
        None,
        "the revocation the fork taught is stored although the message is refused"
    );
    assert_eq!(
        after.device_list_crypto().version(),
        held_before.device_list_crypto().version(),
        "the held version stays"
    );
}
