// SPDX-License-Identifier: AGPL-3.0-only
//! A first message to a real profile (PS-433): a `SQLCipher` file, Argon2id at
//! its production cost, real libsignal sessions and real signed prekey
//! batches. The only double is the hook that makes another handle write in the
//! gap between reading the held record and replacing it.

use std::{
    fs::{File, OpenOptions},
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    envelope::Envelope,
    outbound::OutboundConversation,
    registration::{
        FIRST_VERSION, FirstRecords, first_records, network_ids, one_time_prekey_batch,
    },
};
use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    device_bundle::VerifiedDeviceBundle,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
    registration_id::RegistrationId,
    session::first_message_one_time_prekey_id,
};
use pigeon_proto::directory::OneTimePrekey;

use super::*;

thread_local! {
    /// What runs between reading the held record and replacing it (see
    /// `before_swap`); empty unless a test sets it.
    static BEFORE_SWAP: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs the hook of this test, if it set one.
pub(super) fn run_before_swap_hook() {
    BEFORE_SWAP.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook();
        }
    });
}

fn set_before_swap(hook: impl FnMut() + 'static) {
    BEFORE_SWAP.set(Some(Box::new(hook)));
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

/// Serializes the 256 MiB Argon2 matrices across test processes (handbook
/// "Toolchain").
fn exclusive_memory_lock() -> File {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(std::env::temp_dir().join("pigeon-crypto-argon2-heavy.lock"))
        .unwrap();
    file.lock().unwrap();
    file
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
}

fn verified_device(account: Account, records: &FirstRecords) -> Device {
    let doc = VerifiedIdentityDoc::verify(
        &records.identity_doc,
        &account.account_id().unwrap(),
        None,
        None,
    )
    .unwrap();
    let list = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
    let remote = list.active_device(account.device_id()).unwrap();
    let bundle = VerifiedDeviceBundle::verify(&records.device_bundle, doc.keys(), &remote).unwrap();
    Device {
        account,
        remote,
        bundle,
    }
}

/// A sender: an account with a device key of its own. It needs only its
/// `RemoteDevice`, which the receiver takes from the sender's `DeviceList`.
fn sender(word: &str) -> Device {
    let account = Account::from_seed_bytes(&seed_of(word), RegistrationId::generate()).unwrap();
    let key = DeviceAuthKey::generate().unwrap();
    let records = first_records(
        &account,
        &key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    verified_device(account, &records)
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

    /// The profile opened again from disk, the way the next run does.
    fn restarted(&self) -> Profile {
        let _lock = exclusive_memory_lock();
        Profile::open_or_create(&self.database_path(), PASSWORD.as_bytes(), &self.seed).unwrap()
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
    fn first_message_from(&self, from: &Device, index: usize, text: &[u8]) -> Vec<u8> {
        self.conversation(from, index).seal(text).unwrap()
    }

    fn conversation(&self, from: &Device, index: usize) -> OutboundConversation {
        OutboundConversation::start_to_device(
            &from.account,
            &self.device.remote,
            &self.device.bundle,
            self.one_time_prekeys.get(index),
            clock(),
        )
        .unwrap()
    }
}

fn receiver(batch_size: usize) -> Receiver {
    let seed = seed_of("receiver");
    let directory = tempfile::tempdir().unwrap();
    let profile = {
        let _lock = exclusive_memory_lock();
        Profile::open_or_create(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &seed,
        )
        .unwrap()
    };
    let account = Account::from_seed_bytes(&seed, profile.device().registration_id()).unwrap();
    let key = profile.device().auth_key();
    let mut records = first_records(
        &account,
        key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let batch = one_time_prekey_batch(
        &account,
        key,
        &mut records.private_prekeys,
        NODE_PEER_ID,
        FIRST_VERSION,
        batch_size,
        &|_| false,
    )
    .unwrap();
    profile
        .keep_private_prekeys(&records.private_prekeys)
        .unwrap();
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
    let rewritten_id = first_message_one_time_prekey_id(&rewritten).unwrap();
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

    let plaintext = inbox
        .open_from_device(&bob.device.account, &first, &alice.remote)
        .unwrap();

    assert_eq!(plaintext.as_slice(), b"hello bob");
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
        .open_from_device(&bob.device.account, &first, &alice.remote)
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
        .open_from_device(&bob.device.account, &first, &alice.remote)
        .unwrap();

    let restarted = bob.restarted();
    let replay =
        restarted
            .inbox(clock())
            .open_from_device(&bob.device.account, &first, &alice.remote);

    assert!(matches!(
        replay,
        Err(ReceiveError::Core(CoreError::Crypto(_)))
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
    inbox
        .open_from_device(&bob.device.account, &from_alice, &alice.remote)
        .unwrap();

    let same_run = inbox.open_from_device(&bob.device.account, &from_carol, &carol.remote);
    let restarted = bob.restarted();
    let after_restart =
        restarted
            .inbox(clock())
            .open_from_device(&bob.device.account, &from_carol, &carol.remote);

    assert!(matches!(
        same_run,
        Err(ReceiveError::Core(CoreError::Crypto(_)))
    ));
    assert!(matches!(
        after_restart,
        Err(ReceiveError::Core(CoreError::Crypto(_)))
    ));
    assert_eq!(bob.held_ids().len(), 2);
}

#[test]
fn a_stale_inbox_that_accepts_a_spent_prekey_hands_out_no_plaintext() {
    let bob = receiver(3);
    let (alice, carol, dave) = (sender("alice"), sender("carol"), sender("dave"));
    let from_dave = bob.first_message_from(&dave, 1, b"from dave");
    let from_alice = bob.first_message_from(&alice, 0, b"from alice");
    let from_carol = bob.first_message_from(&carol, 0, b"from carol");
    // The second handle builds its inbox while the prekey is still held.
    let second_handle = bob.restarted();
    let mut stale = second_handle.inbox(clock());
    stale
        .open_from_device(&bob.device.account, &from_dave, &dave.remote)
        .unwrap();
    bob.profile
        .inbox(clock())
        .open_from_device(&bob.device.account, &from_alice, &alice.remote)
        .unwrap();

    let result = stale.open_from_device(&bob.device.account, &from_carol, &carol.remote);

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
    let first = conversation.seal(b"first").unwrap();
    let second = conversation.seal(b"second").unwrap();
    let rewritten = with_rewritten_prekey_id(&second, published[1]);
    let mut inbox = bob.profile.inbox(clock());
    inbox
        .open_from_device(&bob.device.account, &first, &alice.remote)
        .unwrap();
    let held_after_first = sorted(bob.held_ids());

    let plaintext = inbox
        .open_from_device(&bob.device.account, &rewritten, &alice.remote)
        .unwrap();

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

    let refused = inbox.open_from_device(&bob.device.account, &rewritten, &alice.remote);

    assert!(matches!(
        refused,
        Err(ReceiveError::Core(CoreError::Crypto(_)))
    ));
    assert_eq!(sorted(bob.held_ids()), sorted(published));
    let opened = inbox
        .open_from_device(&bob.device.account, &first, &alice.remote)
        .unwrap();
    assert_eq!(opened.as_slice(), b"first");
}

#[test]
fn a_blob_that_does_not_open_changes_no_record_and_keeps_other_sessions() {
    let bob = receiver(3);
    let (alice, mallory) = (sender("alice"), sender("mallory"));
    let published = bob.published_ids();
    let mut conversation = bob.conversation(&alice, 0);
    let first = conversation.seal(b"first").unwrap();
    let second = conversation.seal(b"second").unwrap();
    let mut garbled = bob.first_message_from(&mallory, 1, b"garbled");
    let last = garbled.len() - 1;
    garbled[last] ^= 0x01;
    let mut inbox = bob.profile.inbox(clock());
    inbox
        .open_from_device(&bob.device.account, &first, &alice.remote)
        .unwrap();
    let held_after_first = sorted(bob.held_ids());

    let refused = inbox.open_from_device(&bob.device.account, &garbled, &mallory.remote);

    assert!(matches!(refused, Err(ReceiveError::Core(_))));
    assert_eq!(sorted(bob.held_ids()), held_after_first);
    assert!(held_after_first.contains(&published[1]));
    // Alice's session survived the garbage.
    let opened = inbox
        .open_from_device(&bob.device.account, &second, &alice.remote)
        .unwrap();
    assert_eq!(opened.as_slice(), b"second");
}

#[test]
fn a_profile_without_private_prekeys_refuses_a_first_message() {
    let directory = tempfile::tempdir().unwrap();
    let seed = seed_of("receiver");
    let profile = {
        let _lock = exclusive_memory_lock();
        Profile::open_or_create(
            &directory.path().join("profile.db"),
            PASSWORD.as_bytes(),
            &seed,
        )
        .unwrap()
    };
    let account = Account::from_seed_bytes(&seed, profile.device().registration_id()).unwrap();
    let alice = sender("alice");
    let mut inbox = profile.inbox(clock());

    let result = inbox.open_from_device(&account, b"any blob", &alice.remote);

    assert!(matches!(result, Err(ReceiveError::NoHeldPrekeys)));
}

/// Removes the last one-time prekey of the stored record through another
/// handle, the way a concurrent refill or spend changes it.
fn other_handle_removes_the_last_id(other: &Profile) {
    let mut held = private_prekeys::load_with_seal(
        &other.database,
        &other.root_key,
        other.device.registration_id(),
        device_id().unwrap(),
    )
    .unwrap()
    .unwrap();
    let last = *held.prekeys.one_time_prekey_ids().last().unwrap();
    assert!(held.prekeys.remove_one_time_prekey(last));
    private_prekeys::replace(
        &other.database,
        &other.root_key,
        other.device.registration_id(),
        device_id().unwrap(),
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
    set_before_swap(move || {
        if !fired {
            fired = true;
            other_handle_removes_the_last_id(&other);
        }
    });

    let plaintext = inbox
        .open_from_device(&bob.device.account, &first, &alice.remote)
        .unwrap();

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
    set_before_swap(move || other_handle_removes_the_last_id(&other));

    let result = inbox.open_from_device(&bob.device.account, &first, &alice.remote);

    assert!(matches!(result, Err(ReceiveError::Contended)));
    let held = bob.held_ids();
    assert!(held.contains(&published[0]));
    assert_eq!(held.len(), 5 - OPEN_ATTEMPTS);
}
