// SPDX-License-Identifier: AGPL-3.0-only
//! The established path of the inbox: a message that is not a first message is
//! opened on the stored record a bound first message made. The test reads that
//! record back through the sessions port to play Bob's reply. Real libsignal
//! sessions and real signed records; the sessions table is an in-memory map
//! behind the same port the `SQLCipher` table implements.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash,
    device_auth::DeviceAuthKey,
    error::CryptoError,
    identity_records::{
        AccountKeys,
        device_list::{RemoteDevice, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    mothers,
    registration_id::RegistrationId,
    session::{
        Session,
        record::{ExportedSessionRecord, SessionStoreFailure},
        seen_base_key::{SeenBaseKey, SeenBaseKeys},
        stored::StoredSessions,
    },
};

use super::*;
use crate::{
    frame,
    inbox::ReceivingDevice,
    registration::{first_records, network_ids},
};

mod kind_rule;

/// Alice is test account A, Bob test account B (`pigeon_crypto::mothers`).
const ALICE_SEED: &[u8; 64] = mothers::provisioning_a();
const BOB_SEED: &[u8; 64] = mothers::provisioning_b();

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

/// The sessions table in memory, behind the port of the real one.
#[derive(Default)]
struct MemorySessions(std::collections::HashMap<String, Vec<u8>>);

impl SessionRecordStore for MemorySessions {
    fn read_record(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        let stored = self.0.get(address.as_str());
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site: the in-memory sessions table of a core test, the port without a database; it hands back the bytes Session::commit_record wrote, unchanged (ADR 0011 section 2.6)"
        )]
        let record = stored
            .map(|bytes| ExportedSessionRecord::from_stored_bytes(Zeroizing::new(bytes.clone())));
        Ok(record)
    }

    fn write_record(
        &mut self,
        address: &SessionRecordAddress,
        record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        self.0.insert(address.as_str().to_owned(), record.to_vec());
        Ok(())
    }
}

/// The seen-base-key table in memory, behind the port of the real one: the
/// base keys the test committed.
#[derive(Default)]
struct MemorySeen(Vec<SeenBaseKey>);

impl SeenBaseKeys for MemorySeen {
    fn contains(&self, base_key: &SeenBaseKey) -> Result<bool, CryptoError> {
        Ok(self.0.contains(base_key))
    }
}

/// One device with its published records, verified as a receiver verifies them.
struct Device {
    account: Account,
    auth_key: DeviceAuthKey,
    doc_bytes: Vec<u8>,
    list_bytes: Vec<u8>,
    list: VerifiedDeviceList,
    remote: RemoteDevice,
    /// `remote` with the verified keys of its account.
    peer: SessionPeer,
    bundle: pigeon_crypto::device_bundle::VerifiedDeviceBundle,
    private: Option<PrivatePrekeys>,
}

fn device(seed: &[u8; 64]) -> Device {
    let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
    let auth_key = DeviceAuthKey::generate_for_tests().unwrap();
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    let records = first_records(&account, &auth_key, networks, clock().as_ref()).unwrap();
    let doc = VerifiedIdentityDoc::verify(
        &records.identity_doc,
        &account.account_id().unwrap(),
        None,
        None,
    )
    .unwrap();
    let list = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
    let remote = list.active_device(account.device_id()).unwrap();
    let peer = SessionPeer::new(doc.keys(), &remote).unwrap();
    let bundle = pigeon_crypto::device_bundle::VerifiedDeviceBundle::verify(
        &records.device_bundle,
        doc.keys(),
        &remote,
    )
    .unwrap();
    Device {
        account,
        auth_key,
        doc_bytes: records.identity_doc,
        list_bytes: records.device_list,
        list,
        remote,
        peer,
        bundle,
        private: Some(records.private_prekeys),
    }
}

/// The sender time, in milliseconds, of every `text_envelope`.
const TEXT_SENT_MS: u64 = 1_700_000_123_456;

/// `text` as the text entry of a payload envelope of version 1, with the
/// message id and sender time entries every text carries, the payload every
/// device-bound message carries (`crate::payload`): the text body is the text
/// version byte, then the text; the id is 16 bytes of `0x1D`, the time
/// `TEXT_SENT_MS`.
fn text_envelope(text: &[u8]) -> Vec<u8> {
    let mut envelope = vec![1, 0x01];
    envelope.extend_from_slice(&u32::try_from(1 + text.len()).unwrap().to_be_bytes());
    envelope.push(0x01);
    envelope.extend_from_slice(text);
    envelope.extend_from_slice(&[0x0E, 0, 0, 0, 16]);
    envelope.extend_from_slice(&[0x1D; 16]);
    envelope.extend_from_slice(&[0x10, 0, 0, 0, 8]);
    envelope.extend_from_slice(&TEXT_SENT_MS.to_be_bytes());
    envelope
}

/// Alice's session with Bob and its first message of a text, already framed and
/// sealed.
fn first_message(alice: &Device, bob: &Device) -> (Session, Vec<u8>) {
    first_message_with(alice, bob, &text_envelope(b"first"))
}

/// Alice's session with Bob and a first message that carries `payload` (a
/// payload envelope, built by hand), already framed and sealed.
fn first_message_with(alice: &Device, bob: &Device, payload: &[u8]) -> (Session, Vec<u8>) {
    let mut session = Session::initiate_to_device_with_registration_id(
        &alice.account.identity().unwrap(),
        alice.account.keys().unwrap(),
        alice.account.device_id(),
        alice.account.registration_id(),
        &bob.remote,
        &bob.bundle,
        None,
        clock(),
    )
    .unwrap();
    let pending = session
        .session_binding(&alice.auth_key, &alice.list)
        .unwrap();
    let framed = frame::encode(
        pending.binding(),
        &alice.doc_bytes,
        &alice.list_bytes,
        payload,
    )
    .unwrap();
    let ciphertext = pending
        .seal(&padding::pad_session_start(&framed).unwrap())
        .unwrap();
    (session, envelope_of(alice, ciphertext))
}

fn envelope_of(sender: &Device, ciphertext: Vec<u8>) -> Vec<u8> {
    let keys = sender.account.keys().unwrap();
    Envelope {
        sender_identity: *keys.identity_public_key(),
        sender_claim: claim_of(keys),
        sender_device: sender.account.device_id(),
        ciphertext,
    }
    .encode()
}

/// The claim an honest sender with `keys` writes: its own `pq_key_hash`.
fn claim_of(keys: &AccountKeys) -> ClaimedPqKeyHash {
    ClaimedPqKeyHash::from_bytes(*keys.pq_key_hash().as_bytes())
}

/// Bob's inbox and sessions table after he bound Alice's first message, and
/// Alice's session after she decrypted Bob's reply, so her next message is a
/// ratchet message. Bob's reply is sealed on the stored record (provenance
/// `0x01`: `Session::encrypt` does not read it, the sdk gate does).
fn established() -> (Device, Device, Inbox, MemorySessions, Session) {
    established_between(ALICE_SEED, BOB_SEED, &text_envelope(b"first"))
}

/// [`established`] for the accounts of `alice_seed` and `bob_seed` (one seed
/// twice is two devices of one account) and a first message of `first_payload`.
fn established_between(
    alice_seed: &[u8; 64],
    bob_seed: &[u8; 64],
    first_payload: &[u8],
) -> (Device, Device, Inbox, MemorySessions, Session) {
    let alice = device(alice_seed);
    let mut bob = device(bob_seed);
    let inbox = Inbox::with_prekeys(bob.private.take().unwrap(), clock());
    let mut sessions = MemorySessions::default();
    let mut seen = MemorySeen::default();
    let (mut at_alice, first) = first_message_with(&alice, &bob, first_payload);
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
            .unwrap()
    };
    seen.0.extend(bound.fresh_state());
    bound.commit(&mut sessions).unwrap();

    let stored = sessions
        .read_record(&SessionRecordAddress::of(&alice.remote).unwrap())
        .unwrap()
        .unwrap();
    let mut at_bob = Session::import_record(
        &identity,
        bob.account.keys().unwrap(),
        bob.account.device_id(),
        bob.account.registration_id(),
        &alice.peer,
        stored,
        clock(),
    )
    .unwrap();
    let reply = at_bob.encrypt(b"reply").unwrap();
    at_alice.decrypt(&reply).unwrap();
    at_bob.commit_record(&mut sessions).unwrap();
    (alice, bob, inbox, sessions, at_alice)
}

/// Bob binds the first message `first` of Alice and hands back what the bound message says of its
/// id before the commit, and what the outcome says after it.
fn bound_message_ids(first_payload: &[u8]) -> (Option<MessageId>, Option<MessageId>) {
    let alice = device(ALICE_SEED);
    let mut bob = device(BOB_SEED);
    let inbox = Inbox::with_prekeys(bob.private.take().unwrap(), clock());
    let mut sessions = MemorySessions::default();
    let seen = MemorySeen::default();
    let (_, first) = first_message_with(&alice, &bob, first_payload);
    let identity = bob.account.identity().unwrap();
    let held = StoredSessions::new(
        &identity,
        bob.account.keys().unwrap(),
        bob.account.device_id(),
        bob.account.registration_id(),
        &sessions,
        clock(),
    );
    let bound = inbox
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
        .unwrap();
    let before = bound.message_id().copied();
    drop(held);
    let after = bound.commit(&mut sessions).unwrap().message_id().copied();
    (before, after)
}

#[test]
fn a_bound_first_message_names_the_id_of_its_text_before_it_commits() {
    let (before, after) = bound_message_ids(&text_envelope(b"first"));

    assert_eq!(before, Some(MessageId::from_bytes([0x1D; 16])));
    assert_eq!(after, before);
}

#[test]
fn a_bound_first_message_without_a_text_names_no_id() {
    let mut payload = vec![1, 0x0F, 0, 0, 0, 16];
    payload.extend_from_slice(&[0x2E; 16]);

    let (before, after) = bound_message_ids(&payload);

    assert_eq!(before, None);
    assert_eq!(after, None);
}

#[test]
fn a_message_after_the_reply_is_opened_on_the_session_the_first_message_made() {
    let (alice, bob, inbox, mut sessions, mut at_alice) = established();
    let padded = padding::pad_ratchet(&text_envelope(b"after the reply")).unwrap();
    let ciphertext = at_alice.encrypt(&padded).unwrap();
    assert!(!session::starts_session(&ciphertext).unwrap());
    let sealed = envelope_of(&alice, ciphertext);

    let opened = inbox
        .open_established(
            &bob.account,
            &sealed,
            &alice.peer,
            &mut sessions,
            BlobSource::Mailbox,
        )
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"after the reply");
    assert_eq!(opened.spent_one_time_prekey, None);
    assert!(!opened.is_control());
    assert_eq!(opened.provenance(), SessionProvenance::BoundNotConfirmed);
    assert_eq!(
        opened.message_id(),
        Some(&crate::outbox::MessageId::from_bytes([0x1D; 16]))
    );
    assert_eq!(opened.sender_time_ms(), Some(TEXT_SENT_MS));
    assert_eq!(opened.delivery_ack(), None);
}

#[test]
fn an_acknowledgement_only_message_hands_out_the_id_it_acknowledges_and_no_text() {
    let (alice, bob, inbox, mut sessions, mut at_alice) = established();
    let mut payload = vec![1, 0x0F, 0, 0, 0, 16];
    payload.extend_from_slice(&[0x2E; 16]);
    let ciphertext = at_alice
        .encrypt(&padding::pad_ratchet(&payload).unwrap())
        .unwrap();
    let sealed = envelope_of(&alice, ciphertext);

    let opened = inbox
        .open_established(
            &bob.account,
            &sealed,
            &alice.peer,
            &mut sessions,
            BlobSource::Mailbox,
        )
        .unwrap();

    assert!(opened.is_control());
    assert!(opened.plaintext.is_empty());
    assert_eq!(opened.message_id(), None);
    assert_eq!(opened.sender_time_ms(), None);
    assert_eq!(
        opened.delivery_ack(),
        Some(&crate::outbox::MessageId::from_bytes([0x2E; 16]))
    );
}

#[test]
fn a_raw_payload_on_the_established_path_is_refused_and_the_record_is_kept() {
    let (alice, bob, inbox, mut sessions, mut at_alice) = established();
    let address = SessionRecordAddress::of(&alice.remote).unwrap();
    let before = sessions.0.get(address.as_str()).cloned();
    let ciphertext = at_alice
        .encrypt(&padding::pad_ratchet(b"a raw payload").unwrap())
        .unwrap();
    let sealed = envelope_of(&alice, ciphertext);

    let refused = inbox.open_established(
        &bob.account,
        &sealed,
        &alice.peer,
        &mut sessions,
        BlobSource::Mailbox,
    );

    assert!(matches!(refused, Err(CoreError::PayloadEnvelope(_))));
    assert!(before.is_some());
    assert_eq!(sessions.0.get(address.as_str()).cloned(), before);
}

#[test]
fn the_established_path_refuses_a_sender_the_envelope_does_not_name() {
    let (alice, bob, inbox, mut sessions, mut at_alice) = established();
    let ciphertext = at_alice
        .encrypt(&padding::pad_ratchet(&text_envelope(b"x")).unwrap())
        .unwrap();
    let sealed = envelope_of(&alice, ciphertext);

    let refused = inbox.open_established(
        &bob.account,
        &sealed,
        &bob.peer,
        &mut sessions,
        BlobSource::Mailbox,
    );

    assert_eq!(refused.err(), Some(CoreError::SenderMismatch));
}

/// Alice's next ratchet message on the established session, in an envelope
/// whose header `edit` changes; the envelope is otherwise Alice's own.
fn established_blob_with(
    alice: &Device,
    at_alice: &mut Session,
    edit: impl FnOnce(&mut Envelope),
) -> Vec<u8> {
    let ciphertext = at_alice
        .encrypt(&padding::pad_ratchet(&text_envelope(b"edited header")).unwrap())
        .unwrap();
    let mut envelope = Envelope::decode(&envelope_of(alice, ciphertext)).unwrap();
    edit(&mut envelope);
    envelope.encode()
}

/// The peek names the classical identity key the envelope carries beside the
/// account, and a foreign claim changes the account but not the key: the
/// caller that tests for its own account compares `account_id`, never the key.
#[test]
fn a_peek_names_the_identity_key_of_the_envelope_and_the_account_its_claim_makes() {
    let alice = device(ALICE_SEED);
    let bob = device(BOB_SEED);
    let (_, honest) = first_message(&alice, &bob);
    let mut foreign = Envelope::decode(&honest).unwrap();
    foreign.sender_claim = claim_of(&mothers::account_keys_b().unwrap());

    let own = Inbox::peek_sender(&honest).unwrap();
    let claimed_foreign = Inbox::peek_sender(&foreign.encode()).unwrap();

    let alice_keys = alice.account.keys().unwrap();
    assert_eq!(own.identity_key, *alice_keys.identity_public_key());
    assert_eq!(own.account_id, *alice_keys.account_id());
    assert_eq!(claimed_foreign.identity_key, own.identity_key);
    assert_ne!(claimed_foreign.account_id, own.account_id);
}

/// The identity key and the device id are Alice's, the claim is Bob's
/// `pq_key_hash`: the two name another account than Alice's, so the open
/// stops before the record is read, while the same ciphertext under Alice's
/// own claim opens (the session would decrypt it).
#[test]
fn an_established_blob_whose_claim_names_another_account_is_refused_with_sender_mismatch() {
    let (alice, bob, inbox, mut sessions, mut at_alice) = established();
    let address = SessionRecordAddress::of(&alice.remote).unwrap();
    let before = sessions.0.get(address.as_str()).cloned();
    let foreign = claim_of(&mothers::account_keys_b().unwrap());
    let sealed = established_blob_with(&alice, &mut at_alice, |envelope| {
        envelope.sender_claim = foreign;
    });

    let refused = inbox.open_established(
        &bob.account,
        &sealed,
        &alice.peer,
        &mut sessions,
        BlobSource::Mailbox,
    );

    assert_eq!(refused.err(), Some(CoreError::SenderMismatch));
    assert_eq!(sessions.0.get(address.as_str()).cloned(), before);
    let mut honest = Envelope::decode(&sealed).unwrap();
    honest.sender_claim = claim_of(alice.account.keys().unwrap());
    let opened = inbox
        .open_established(
            &bob.account,
            &honest.encode(),
            &alice.peer,
            &mut sessions,
            BlobSource::Mailbox,
        )
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"edited header");
}

/// The identity key and the claim name Alice's account, the device id is 2,
/// a device Alice's account does not hold: the open stops before the record
/// of Alice's device 1 is read, while the same ciphertext under device 1
/// opens.
#[test]
fn an_established_blob_of_another_device_id_of_the_same_account_is_refused_with_sender_mismatch() {
    let (alice, bob, inbox, mut sessions, mut at_alice) = established();
    let address = SessionRecordAddress::of(&alice.remote).unwrap();
    let before = sessions.0.get(address.as_str()).cloned();
    let sealed = established_blob_with(&alice, &mut at_alice, |envelope| {
        envelope.sender_device = DeviceId::new(2).unwrap();
    });
    assert_eq!(alice.remote.device_id().get(), 1);

    let refused = inbox.open_established(
        &bob.account,
        &sealed,
        &alice.peer,
        &mut sessions,
        BlobSource::Mailbox,
    );

    assert_eq!(refused.err(), Some(CoreError::SenderMismatch));
    assert_eq!(sessions.0.get(address.as_str()).cloned(), before);
    let mut honest = Envelope::decode(&sealed).unwrap();
    honest.sender_device = alice.remote.device_id();
    let opened = inbox
        .open_established(
            &bob.account,
            &honest.encode(),
            &alice.peer,
            &mut sessions,
            BlobSource::Mailbox,
        )
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"edited header");
}

#[test]
fn an_unpadded_plaintext_on_the_established_path_is_refused() {
    let (alice, bob, inbox, mut sessions, mut at_alice) = established();
    let ciphertext = at_alice.encrypt(b"not padded").unwrap();
    let sealed = envelope_of(&alice, ciphertext);

    let refused = inbox.open_established(
        &bob.account,
        &sealed,
        &alice.peer,
        &mut sessions,
        BlobSource::Mailbox,
    );

    assert!(matches!(refused, Err(CoreError::Padding(_))));
}

/// A sessions table over `inner` whose reads, or whose writes, fail: a fault of
/// the store, whatever the cause (the database is busy, the file is not
/// readable).
struct FailingSessions<'inner> {
    inner: &'inner mut MemorySessions,
    reads_fail: bool,
    writes_fail: bool,
}

impl SessionRecordStore for FailingSessions<'_> {
    fn read_record(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        if self.reads_fail {
            return Err(SessionStoreFailure);
        }
        self.inner.read_record(address)
    }

    fn write_record(
        &mut self,
        address: &SessionRecordAddress,
        record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        if self.writes_fail {
            return Err(SessionStoreFailure);
        }
        self.inner
            .0
            .insert(address.as_str().to_owned(), record.to_vec());
        Ok(())
    }
}

/// A store that fails is a store failure and nothing else, so the receiver can
/// keep the blob (it is not decided by the blob bytes): the record is not
/// advanced by the open that failed, and the same message opens afterwards.
#[test]
fn a_store_fault_on_the_established_path_is_a_store_failure_and_the_record_is_kept() {
    let (alice, bob, inbox, mut sessions, mut at_alice) = established();
    let address = SessionRecordAddress::of(&alice.remote).unwrap();
    let before = sessions.0.get(address.as_str()).cloned();
    let ciphertext = at_alice
        .encrypt(&padding::pad_ratchet(&text_envelope(b"after the fault")).unwrap())
        .unwrap();
    let sealed = envelope_of(&alice, ciphertext);

    for (reads_fail, writes_fail) in [(true, false), (false, true)] {
        let mut faulty = FailingSessions {
            inner: &mut sessions,
            reads_fail,
            writes_fail,
        };
        let refused = inbox.open_established(
            &bob.account,
            &sealed,
            &alice.peer,
            &mut faulty,
            BlobSource::Mailbox,
        );

        assert_eq!(
            refused.err(),
            Some(CoreError::SessionRecord(SessionRecordError::StoreFailed)),
            "reads fail: {reads_fail}, writes fail: {writes_fail}"
        );
        assert!(before.is_some());
        assert_eq!(
            sessions.0.get(address.as_str()).cloned(),
            before,
            "the record is byte-equal to what it was"
        );
    }

    let opened = inbox
        .open_established(
            &bob.account,
            &sealed,
            &alice.peer,
            &mut sessions,
            BlobSource::Mailbox,
        )
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"after the fault");
}
