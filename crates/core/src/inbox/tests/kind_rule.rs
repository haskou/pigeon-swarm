// SPDX-License-Identifier: AGPL-3.0-only
//! The kind rule of the own-device grant batch (spec §3.8.11, "Kind") on both
//! paths of the inbox: a payload from a device of the opening account is exactly
//! one entry of kind `0x0D`, and a payload from any other account has none. A
//! refused message stores nothing. Real libsignal sessions and real signed
//! records; only the payload envelopes are written by hand, because the writer
//! of the batch cannot make what the rule refuses.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::payload_envelope::PayloadEnvelopeError;

use super::*;

const TEXT_KIND: u8 = 0x01;
const GRANT_KIND: u8 = 0x0C;
const BATCH_KIND: u8 = 0x0D;

/// A grant record for the network `public` (version 1, mailbox `0x11` x 32, a
/// private key of `0x22` x 32, registration version 1, node `node-a`).
fn grant_record() -> Vec<u8> {
    let mut record = vec![1, 6];
    record.extend_from_slice(b"public");
    record.extend_from_slice(&[0x11; 32]);
    record.extend_from_slice(&[0x22; 32]);
    record.extend_from_slice(&1_u64.to_be_bytes());
    record.push(6);
    record.extend_from_slice(b"node-a");
    record
}

/// The one-entry batch body of `sender`: its account, the hash of its device
/// key and a grant record.
fn batch_body(sender: &Device) -> Vec<u8> {
    let key: DeviceAuthPublicKey = sender.auth_key.public_key().unwrap();
    let mut body = vec![0x01, 0x00, 0x01];
    body.extend_from_slice(sender.account.keys().unwrap().account_id().as_bytes());
    body.extend_from_slice(&key.device_address_hash());
    body.extend_from_slice(&grant_record());
    body
}

/// An envelope of version 1 with these entries, in the order given.
fn envelope(entries: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![1];
    for (kind, body) in entries {
        bytes.push(*kind);
        bytes.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(body);
    }
    bytes
}

/// The payloads of the kind rule: what an own device may send and what it may
/// not, as the entries of its envelope.
struct Payloads {
    batch: Vec<u8>,
    text: Vec<u8>,
    grant: Vec<u8>,
    batch_and_text: Vec<u8>,
}

fn payloads(sender: &Device) -> Payloads {
    let batch_body = batch_body(sender);
    let record = grant_record();
    Payloads {
        batch: envelope(&[(BATCH_KIND, &batch_body)]),
        text: text_envelope(b"text"),
        grant: envelope(&[(GRANT_KIND, &record)]),
        batch_and_text: envelope(&[(TEXT_KIND, b"\x01text"), (BATCH_KIND, &batch_body)]),
    }
}

/// Opens the first message that carries `payload` from `alice` to `bob` and
/// returns what the bind said, plus what the receiver stored (the sessions
/// table and the seen base keys) when the commit ran.
fn first_message_outcome(
    alice: &Device,
    bob: &mut Device,
    payload: &[u8],
) -> (Result<OpenOutcome, CoreError>, MemorySessions, MemorySeen) {
    let inbox = Inbox::with_prekeys(bob.private.take().unwrap(), clock());
    let sessions = MemorySessions::default();
    let seen = MemorySeen::default();
    let (_, first) = first_message_with(alice, bob, payload);
    let identity = bob.account.identity().unwrap();
    let bound = {
        let held = StoredSessions::new(
            &identity,
            bob.account.keys().unwrap(),
            bob.account.device_id(),
            bob.account.registration_id(),
            &sessions,
            clock(),
        );
        inbox
            .begin_first_message(
                &ReceivingDevice::new(
                    &identity,
                    bob.account.keys().unwrap(),
                    bob.auth_key.public_key().unwrap(),
                ),
                &first,
                None,
                &held,
                &seen,
            )
            .unwrap()
            .bind(&alice.peer)
    };
    let mut sessions = sessions;
    let outcome = bound.and_then(|bound| bound.commit(&mut sessions));
    (outcome, sessions, seen)
}

#[test]
fn a_first_message_from_an_own_device_is_opened_only_as_one_batch() {
    let alice = device(ALICE_SEED);
    let mut sibling = device(ALICE_SEED);

    let payloads = payloads(&alice);
    let (outcome, sessions, _) = first_message_outcome(&alice, &mut sibling, &payloads.batch);

    let mut opened = outcome.expect("the batch was opened");
    assert!(opened.is_control());
    let batch = opened.take_own_grant_batch().expect("the batch was held");
    let [entry] = batch.entries() else {
        panic!("one entry expected");
    };
    assert_eq!(
        entry.account_id(),
        alice.account.keys().unwrap().account_id().as_bytes()
    );
    assert_eq!(
        entry.device_key_hash(),
        &alice.auth_key.public_key().unwrap().device_address_hash()
    );
    assert_eq!(entry.grant().network_id().as_bytes(), b"public");
    assert!(opened.take_own_grant_batch().is_none(), "taken once");
    assert!(opened.take_write_grant().is_none());
    assert_eq!(sessions.rows.len(), 1, "the session of the bound message");
}

#[test]
fn the_kind_rule_refuses_every_other_first_message_of_an_own_device_and_stores_nothing() {
    let alice = device(ALICE_SEED);
    let payloads = payloads(&alice);
    let cases = [
        ("a text only", payloads.text),
        ("a write grant only", payloads.grant),
        ("a batch beside a text", payloads.batch_and_text),
    ];

    for (name, payload) in cases {
        let mut sibling = device(ALICE_SEED);
        let (outcome, sessions, seen) = first_message_outcome(&alice, &mut sibling, &payload);

        assert_eq!(
            outcome.err(),
            Some(CoreError::PayloadEnvelope(
                PayloadEnvelopeError::OwnPayloadNotGrantBatch
            )),
            "{name}"
        );
        assert!(sessions.rows.is_empty(), "{name}: no session stored");
        assert!(seen.is_empty(), "{name}: no base key kept");
    }
}

#[test]
fn a_first_message_from_another_account_with_a_batch_is_refused_and_stores_nothing() {
    let alice = device(ALICE_SEED);
    let mut bob = device(BOB_SEED);
    let payloads = payloads(&alice);

    let (outcome, sessions, seen) = first_message_outcome(&alice, &mut bob, &payloads.batch);

    assert_eq!(
        outcome.err(),
        Some(CoreError::PayloadEnvelope(
            PayloadEnvelopeError::GrantBatchFromAnotherAccount
        ))
    );
    assert!(sessions.rows.is_empty());
    assert!(seen.is_empty(), "no base key kept");
}

#[test]
fn a_first_message_from_another_account_with_a_text_is_still_opened() {
    let alice = device(ALICE_SEED);
    let mut bob = device(BOB_SEED);

    let (outcome, _, _) = first_message_outcome(&alice, &mut bob, &text_envelope(b"hello"));

    let mut opened = outcome.expect("the text was opened");
    assert_eq!(opened.plaintext.as_slice(), b"hello");
    assert!(opened.take_own_grant_batch().is_none());
}

/// Alice's next ratchet message carrying `payload`, sealed on the session.
fn sealed_on(alice: &Device, at_alice: &mut Session, payload: &[u8]) -> Vec<u8> {
    let ciphertext = at_alice
        .encrypt(&padding::pad_ratchet(payload).unwrap())
        .unwrap();
    envelope_of(alice, ciphertext)
}

#[test]
fn an_established_message_from_an_own_device_is_opened_only_as_one_batch() {
    let alice = device(ALICE_SEED);
    let first = payloads(&alice).batch;
    let (alice, bob, inbox, mut sessions, mut at_alice) =
        established_between(ALICE_SEED, ALICE_SEED, &first);
    let address = SessionRecordAddress::of(&alice.remote).unwrap();
    let payloads = payloads(&alice);

    let sealed = sealed_on(&alice, &mut at_alice, &payloads.batch);
    let mut opened = inbox
        .open_established(
            &bob.account,
            &sealed,
            &alice.peer,
            &mut sessions,
            BlobSource::Mailbox,
        )
        .unwrap();
    assert!(opened.take_own_grant_batch().is_some());

    for (name, payload) in [
        ("a text only", &payloads.text),
        ("a write grant only", &payloads.grant),
        ("a batch beside a text", &payloads.batch_and_text),
    ] {
        let before = sessions.rows.get(address.as_str()).cloned();
        let sealed = sealed_on(&alice, &mut at_alice, payload);

        let refused = inbox.open_established(
            &bob.account,
            &sealed,
            &alice.peer,
            &mut sessions,
            BlobSource::Mailbox,
        );

        assert_eq!(
            refused.err(),
            Some(CoreError::PayloadEnvelope(
                PayloadEnvelopeError::OwnPayloadNotGrantBatch
            )),
            "{name}"
        );
        assert_eq!(
            sessions.rows.get(address.as_str()).cloned(),
            before,
            "{name}: record kept"
        );
    }
}

#[test]
fn an_established_message_from_another_account_with_a_batch_is_refused_and_the_record_is_kept() {
    let (alice, bob, inbox, mut sessions, mut at_alice) = established();
    let address = SessionRecordAddress::of(&alice.remote).unwrap();
    let before = sessions.rows.get(address.as_str()).cloned();
    let batch = payloads(&alice).batch;

    for payload in [
        &batch,
        &envelope(&[(TEXT_KIND, b"\x01text"), (BATCH_KIND, &batch_body(&alice))]),
    ] {
        let sealed = sealed_on(&alice, &mut at_alice, payload);

        let refused = inbox.open_established(
            &bob.account,
            &sealed,
            &alice.peer,
            &mut sessions,
            BlobSource::Mailbox,
        );

        assert_eq!(
            refused.err(),
            Some(CoreError::PayloadEnvelope(
                PayloadEnvelopeError::GrantBatchFromAnotherAccount
            ))
        );
        assert_eq!(sessions.rows.get(address.as_str()).cloned(), before);
    }
}
