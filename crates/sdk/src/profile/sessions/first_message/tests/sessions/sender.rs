// SPDX-License-Identifier: AGPL-3.0-only
//! Who a message names as its sender (`linking/existing_side/existing/route.rs`,
//! `MessageSender`): the device whose session opened it, as the profile
//! confirmed it in this open (`ListsFetched` in
//! `pigeon_core::send::fetched_lists`, the receive side), never the clear
//! header of the blob. Real profiles (`SQLCipher` files,
//! Argon2id), real libsignal sessions, real signed records; the only double is
//! the directory connection.
//!
//! The attacker is a real account with a real session with Alice, whose list
//! this open of Alice's profile fetched like Carol's: what it can do is write a
//! blob whose header names Carol. Such a blob does not open, so nothing is
//! returned, and Carol's own next message still opens with Carol as its
//! sender. The case where the header names one device and the envelope another
//! cannot be built from the outside of the core (the header is the envelope):
//! the core refuses it as `SenderMismatch` (`crates/core/tests/it/device_bound.rs`).

use super::*;
use pigeon_core::error::CoreError;
use pigeon_crypto::error::CryptoError;

use crate::error::CoreCause;
use crate::{linking::InboxOutcome, profile::InboxError};

/// Alice sent a first message to Carol and to Mallory, and each opened it: this
/// open of Alice's profile fetched both lists, so a message of either on its
/// session names its sender. Mallory is the attacker.
async fn alice_wrote_to_carol_and_mallory() -> (Party, Party, Party) {
    let alice = party("alice", 3).await;
    let (mut carol, mut mallory) = (party("carol", 3).await, party("mallory", 3).await);
    for contact in [&mut carol, &mut mallory] {
        let first = send(&alice, contact, b"first").await.unwrap();
        open(contact, &first).unwrap();
    }
    (alice, carol, mallory)
}

/// `party` opens `blob` through the one public entry of its inbox.
async fn open_or_link(party: &Party, blob: &[u8]) -> Result<InboxOutcome, InboxError> {
    let handle = party.profile.device_account().unwrap();
    party
        .profile
        .inbox(clock())
        .open_or_link(&handle, blob)
        .await
}

/// `blob` with a clear header that names the device of `named` instead of the
/// sender's (its identity key, its own `pq_key_hash` claim and its device id,
/// so the header names `named`'s account): the one thing a writer of Alice's
/// mailbox can change freely.
fn naming(blob: &[u8], named: &Party) -> Vec<u8> {
    let mut envelope = Envelope::decode(blob).unwrap();
    let keys = named.account.keys().unwrap();
    envelope.sender_identity = *keys.identity_public_key();
    envelope.sender_claim = ClaimedPqKeyHash::from_bytes(*keys.pq_key_hash().as_bytes());
    envelope.sender_device = named.account.device_id();
    envelope.encode()
}

/// The account and the device `outcome` names as its sender, for a message.
fn sender_of(outcome: &InboxOutcome) -> Option<(AccountId, DeviceId)> {
    match outcome {
        InboxOutcome::Message(_, sender) => {
            Some((*sender.account_id_crypto(), sender.device_id().to_crypto()))
        }
        InboxOutcome::UnconfirmedMessage(_)
        | InboxOutcome::MessageRequest { .. }
        | InboxOutcome::Control
        | InboxOutcome::Linking(_) => None,
    }
}

/// The account and the device of `party`'s device.
fn device_of(party: &Party) -> (AccountId, DeviceId) {
    (party.account_id(), party.account.device_id())
}

#[tokio::test]
async fn the_outcome_names_the_device_the_session_authenticated() {
    let (mut alice, carol, mallory) = alice_wrote_to_carol_and_mallory().await;
    let from_carol = send(&carol, &mut alice, b"from carol").await.unwrap();
    let from_mallory = send(&mallory, &mut alice, b"from mallory").await.unwrap();

    let carols = open_or_link(&alice, &from_carol).await.unwrap();
    let mallorys = open_or_link(&alice, &from_mallory).await.unwrap();

    assert!(matches!(&carols, InboxOutcome::Message(text, _) if text.as_slice() == b"from carol"));
    assert_eq!(sender_of(&carols), Some(device_of(&carol)));
    assert!(
        matches!(&mallorys, InboxOutcome::Message(text, _) if text.as_slice() == b"from mallory")
    );
    assert_eq!(sender_of(&mallorys), Some(device_of(&mallory)));
}

#[tokio::test]
async fn a_header_naming_a_verified_contact_on_an_attacker_session_is_refused_with_no_output() {
    let (mut alice, carol, mallory) = alice_wrote_to_carol_and_mallory().await;
    let from_mallory = send(&mallory, &mut alice, b"I am carol").await.unwrap();
    assert!(!starts_session(&from_mallory), "a message on the session");

    let forged = open_or_link(&alice, &naming(&from_mallory, &carol)).await;

    let refusal = forged.err();
    assert!(
        matches!(
            refusal,
            Some(InboxError::Receive(ReceiveError::Core(CoreCause(
                CoreError::Crypto(CryptoError::DecryptionFailed)
            ))))
        ),
        "the blob opens on no session of Carol: nothing is returned: {refusal:?}"
    );
    // Carol's session was not moved: her next message opens, as hers.
    let from_carol = send(&carol, &mut alice, b"from carol").await.unwrap();
    let carols = open_or_link(&alice, &from_carol).await.unwrap();
    assert_eq!(sender_of(&carols), Some(device_of(&carol)));
}

#[tokio::test]
async fn a_first_message_whose_header_names_a_verified_contact_is_refused_with_no_output() {
    let (mut alice, carol, _mallory) = alice_wrote_to_carol_and_mallory().await;
    // A new account, Eve, starts a session with Alice: its first message
    // carries its own records, and its header is rewritten to name Carol.
    let eve = party("eve", 3).await;
    let first = send(&eve, &mut alice, b"I am carol").await.unwrap();
    assert!(starts_session(&first), "a session-starting message");

    let forged = open_or_link(&alice, &naming(&first, &carol)).await;

    let refusal = forged.err();
    assert!(
        matches!(
            refusal,
            Some(InboxError::Receive(ReceiveError::Core(CoreCause(
                CoreError::Crypto(CryptoError::UntrustedIdentity)
            ))))
        ),
        "the identity inside the message is not Carol's: nothing is returned: {refusal:?}"
    );
    let from_carol = send(&carol, &mut alice, b"from carol").await.unwrap();
    let carols = open_or_link(&alice, &from_carol).await.unwrap();
    assert_eq!(sender_of(&carols), Some(device_of(&carol)));
}

#[tokio::test]
async fn an_unconfirmed_message_never_carries_a_sender() {
    let (mut alice, carol, _mallory) = alice_wrote_to_carol_and_mallory().await;
    alice.restart();
    let after_the_restart = send(&carol, &mut alice, b"after the restart")
        .await
        .unwrap();

    let outcome = open_or_link(&alice, &after_the_restart).await.unwrap();

    // The pattern names every field of the variant with no `..`: a sender field
    // added to it would not compile here.
    let InboxOutcome::UnconfirmedMessage(text) = &outcome else {
        panic!("no list was fetched in this open: the message is unconfirmed");
    };
    assert_eq!(text.as_slice(), b"after the restart");
    assert_eq!(sender_of(&outcome), None);
}
