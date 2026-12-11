// SPDX-License-Identifier: AGPL-3.0-only
//! What the receiver does with a blob that does not open, by the class of the
//! refusal (the table of `refusal.rs`): a blob that can never open is
//! confirmed and deleted, a blob refused for a local cause is kept and opens on a
//! later read, and neither is ever opened twice by one poll.

use pigeon_core::error::CoreError;
use pigeon_core::{account::Account, envelope::Envelope, payload::BlobSource};
use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash, device::DeviceId, error::CryptoError,
    identity_records::AccountKeys, registration_id::RegistrationId,
    session::record::SessionRecordError,
};
use pigeon_store::error::{ContactError, StoreError};

use super::doubles::{Class, Confirm, Fixture, Node, ScriptedOpens, Step, digest_of, text_of};
use crate::error::{CoreCause, StoreCause};
use crate::profile::ReceiveError;

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();

/// The keys of an account that is not the profile's.
fn stranger_keys() -> AccountKeys {
    Account::from_seed_bytes(SEED, RegistrationId::generate())
        .unwrap()
        .keys()
        .unwrap()
        .clone()
}

/// A blob with a readable header that names the account of `keys` (its
/// identity key and its own `pq_key_hash`) and a ciphertext no session made.
fn blob_naming(keys: &AccountKeys, ciphertext_len: usize) -> Vec<u8> {
    Envelope {
        sender_identity: *keys.identity_public_key(),
        sender_claim: ClaimedPqKeyHash::from_bytes(*keys.pq_key_hash().as_bytes()),
        sender_device: DeviceId::new(1).unwrap(),
        ciphertext: vec![0xA5; ciphertext_len],
    }
    .encode()
}

fn confirmed_once(node: &Node, source: BlobSource, blob: &[u8]) {
    let class = match source {
        BlobSource::Mailbox => Class::Own,
        BlobSource::IntroQueue => Class::Named,
    };
    let confirms = node.confirms();
    assert_eq!(
        confirms.len(),
        1,
        "one confirm for the blob that cannot open"
    );
    assert_eq!(confirms[0].class, class);
    assert_eq!(confirms[0].digests, vec![digest_of(blob)]);
    assert!(node.held(source).is_empty(), "the node deleted the blob");
}

#[tokio::test]
async fn a_garbage_blob_is_confirmed_and_deleted_whichever_shape_the_garbage_has() {
    // Not an envelope at all, a readable header over a ciphertext no session
    // made (the length of a ratchet message and of a first message), and the
    // same under a header naming an account the profile does not know.
    let shapes = [
        vec![0x5A; 4_000],
        blob_naming(&stranger_keys(), 1_000),
        blob_naming(&stranger_keys(), 14_000),
    ];
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        for garbage in &shapes {
            let fixture = Fixture::new();
            let node = Node::default();
            node.put(source, garbage.clone());
            let mut receiver = fixture.receiver(&node);

            let outcome = receiver.poll().await.unwrap();

            assert!(outcome.is_none(), "garbage opens as nothing");
            confirmed_once(&node, source, garbage);
        }
    }
}

#[tokio::test]
async fn a_blob_whose_header_names_an_unknown_account_is_confirmed_and_deleted() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = blob_naming(&stranger_keys(), 500);
    node.put(BlobSource::Mailbox, blob.clone());
    let mut receiver = fixture.receiver(&node);

    assert!(receiver.poll().await.unwrap().is_none());

    confirmed_once(&node, BlobSource::Mailbox, &blob);
}

#[tokio::test]
async fn a_blob_refused_for_good_is_given_to_the_handler_once_even_when_its_confirm_is_lost() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = vec![7_u8; 100];
    node.put(BlobSource::Mailbox, blob.clone());
    node.answer_next_confirm(Err(crate::error::TransportError::TimedOut));
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Refuses(|| ReceiveError::PrekeyAlreadySpent)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));

    receiver.poll().await.unwrap();
    receiver.poll().await.unwrap();

    assert_eq!(
        opens.times_given(&blob),
        1,
        "a replayed blob is not opened twice"
    );
}

/// A refusal named for its failure message.
type NamedRefusal = (&'static str, fn() -> ReceiveError);

/// The refusals that are the state of one account that no retry repairs: a contact held beside
/// its tombstone (or a tombstone that does not read back), and no contact for the sender.
fn contact_state_refusals() -> Vec<NamedRefusal> {
    vec![
        ("Store(ContactTombstoneMalformed)", || {
            ReceiveError::Store(StoreCause(StoreError::Contact(
                ContactError::ContactTombstoneMalformed,
            )))
        }),
        ("Store(ContactUnknown)", || {
            ReceiveError::Store(StoreCause(StoreError::Contact(
                ContactError::ContactUnknown,
            )))
        }),
    ]
}

#[tokio::test]
async fn a_blob_of_an_account_whose_contact_state_cannot_be_repaired_is_confirmed_and_deleted() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        for (name, refusal) in contact_state_refusals() {
            let fixture = Fixture::new();
            let node = Node::default();
            let blob = format!("a message refused as {name}").into_bytes();
            node.put(source, blob.clone());
            let opens = ScriptedOpens::default();
            opens.script(&blob, &[Step::Refuses(refusal)]);
            let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

            let outcome = receiver.poll().await.unwrap();

            assert!(outcome.is_none(), "{name}: refused");
            confirmed_once(&node, source, &blob);
        }
    }
}

/// The refusals a local cause makes: the receiver keeps the blob.
fn retryable_refusals() -> Vec<NamedRefusal> {
    vec![
        ("Contended", || ReceiveError::Contended),
        ("NoHeldPrekeys", || ReceiveError::NoHeldPrekeys),
        ("Store(BackendFault)", || {
            ReceiveError::Store(StoreCause(StoreError::BackendFault(Some(5))))
        }),
        ("Store(Io)", || {
            ReceiveError::Store(StoreCause(StoreError::Io(
                std::io::ErrorKind::PermissionDenied,
            )))
        }),
        ("Core(SessionStoreFailed)", || {
            ReceiveError::Core(CoreCause(CoreError::Crypto(
                CryptoError::SessionStoreFailed,
            )))
        }),
        ("Core(SessionRecord(StoreFailed))", || {
            ReceiveError::Core(CoreCause(CoreError::SessionRecord(
                SessionRecordError::StoreFailed,
            )))
        }),
    ]
}

#[tokio::test]
async fn each_retryable_refusal_keeps_the_blob_and_a_later_read_opens_it() {
    for source in [BlobSource::Mailbox, BlobSource::IntroQueue] {
        for (name, refusal) in retryable_refusals() {
            let fixture = Fixture::new();
            let node = Node::default();
            let blob = format!("an honest message refused as {name}").into_bytes();
            node.put(source, blob.clone());
            let opens = ScriptedOpens::default();
            opens.script(&blob, &[Step::Refuses(refusal), Step::Refuses(refusal)]);
            let mut receiver = fixture.receiver_opening(&node, Box::new(opens.clone()));

            let first = receiver.poll().await.unwrap();
            let second = receiver.poll().await.unwrap();
            let third = receiver.poll().await.unwrap();

            assert!(first.is_none() && second.is_none(), "{name}: refused twice");
            assert_eq!(text_of(third), blob, "{name}: the third read opens it");
            assert!(node.confirms().is_empty(), "{name}: nothing was confirmed");
            assert_eq!(node.held(source), vec![blob.clone()], "{name}: kept");
            assert_eq!(
                opens.times_given(&blob),
                3,
                "{name}: opened again each poll"
            );
        }
    }
}

#[tokio::test]
async fn a_contended_blob_is_kept_and_opens_on_the_next_poll() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (contended, behind) = (vec![1_u8; 10], vec![2_u8; 10]);
    node.put(BlobSource::Mailbox, contended.clone());
    node.put(BlobSource::Mailbox, behind.clone());
    let opens = ScriptedOpens::default();
    opens.script(&contended, &[Step::Refuses(|| ReceiveError::Contended)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    // The blob behind it opens first: a refused blob does not hold the queue.
    assert_eq!(text_of(receiver.poll().await.unwrap()), behind);
    assert!(
        node.confirms().is_empty(),
        "the blob returned is not confirmed yet"
    );
    assert_eq!(text_of(receiver.poll().await.unwrap()), contended);
    // The second poll confirmed what the caller of the first one took, and
    // nothing of the blob that was refused.
    let confirmed: Vec<_> = node.confirms().into_iter().map(|c| c.digests).collect();
    assert_eq!(confirmed, vec![vec![digest_of(&behind)]]);
}

#[tokio::test]
async fn a_blob_refused_for_no_held_prekeys_is_kept_and_opens_once_the_prekeys_are_held() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = vec![3_u8; 10];
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Refuses(|| ReceiveError::NoHeldPrekeys)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    assert!(receiver.poll().await.unwrap().is_none());
    assert_eq!(node.held(BlobSource::Mailbox), vec![blob.clone()]);
    assert_eq!(text_of(receiver.poll().await.unwrap()), blob);
}

#[tokio::test]
async fn a_store_fault_keeps_the_blob_and_a_later_read_opens_it() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = vec![4_u8; 10];
    node.put(BlobSource::IntroQueue, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(
        &blob,
        &[Step::Refuses(|| {
            ReceiveError::Store(StoreCause(StoreError::BackendFault(None)))
        })],
    );
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    assert!(receiver.poll().await.unwrap().is_none());
    assert_eq!(node.confirms(), Vec::<Confirm>::new());
    assert_eq!(text_of(receiver.poll().await.unwrap()), blob);
}

#[tokio::test]
async fn a_confirm_is_sent_for_a_blob_refused_for_good_and_not_for_one_refused_for_a_local_cause() {
    let fixture = Fixture::new();
    let node = Node::default();
    let (never, later) = (vec![5_u8; 10], vec![6_u8; 10]);
    node.put(BlobSource::Mailbox, never.clone());
    node.put(BlobSource::Mailbox, later.clone());
    let opens = ScriptedOpens::default();
    opens.script(&never, &[Step::Refuses(|| ReceiveError::NoActiveHolder)]);
    opens.script(&later, &[Step::Refuses(|| ReceiveError::Contended)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    receiver.poll().await.unwrap();

    assert_eq!(
        node.confirms(),
        vec![Confirm {
            class: Class::Own,
            time_ms: node.confirms()[0].time_ms,
            digests: vec![digest_of(&never)],
        }]
    );
    assert_eq!(node.held(BlobSource::Mailbox), vec![later]);
}

/// The envelope bytes alone make the refusal (spec section 3.11.3 step 1), so
/// the node may delete the blob: no later read could open it.
#[tokio::test]
async fn a_blob_with_the_own_key_and_a_foreign_claim_is_confirmed_as_refused_for_good() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = vec![7_u8; 10];
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[Step::Refuses(|| ReceiveError::OwnKeyForeignClaim)]);
    let mut receiver = fixture.receiver_opening(&node, Box::new(opens));

    assert!(receiver.poll().await.unwrap().is_none());

    assert_eq!(
        node.confirms(),
        vec![Confirm {
            class: Class::Own,
            time_ms: node.confirms()[0].time_ms,
            digests: vec![digest_of(&blob)],
        }]
    );
    assert_eq!(node.held(BlobSource::Mailbox), Vec::<Vec<u8>>::new());
}
