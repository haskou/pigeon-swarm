// SPDX-License-Identifier: AGPL-3.0-only
//! The established path of the inbox: a message that is not a first message is
//! opened on the stored record a bound first message made (PS-484). The test
//! reads that record back through the sessions port to play Bob's reply. Real
//! libsignal sessions and real signed records; the sessions table is an
//! in-memory map behind the same port the `SQLCipher` table implements.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    error::CryptoError,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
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
    registration::{first_records, network_ids},
};

const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8; 64] = b"9876543210zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkji";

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
            reason = "reviewed site (PS-881): the in-memory sessions table of a core test, the port without a database; it hands back the bytes Session::commit_record wrote, unchanged (ADR 0011 section 2.6, SL-RULE483 F1)"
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
        bundle,
        private: Some(records.private_prekeys),
    }
}

/// `text` as the one text entry of a payload envelope of version 1, the
/// payload every device-bound message carries (`crate::payload`).
fn text_envelope(text: &[u8]) -> Vec<u8> {
    let mut envelope = vec![1, 0x01];
    envelope.extend_from_slice(&u32::try_from(text.len()).unwrap().to_be_bytes());
    envelope.extend_from_slice(text);
    envelope
}

/// Alice's session with Bob and its first message, already framed and sealed.
fn first_message(alice: &Device, bob: &Device) -> (Session, Vec<u8>) {
    let mut session = Session::initiate_to_device_with_registration_id(
        &alice.account.identity().unwrap(),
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
        &text_envelope(b"first"),
    )
    .unwrap();
    let ciphertext = pending
        .seal(&padding::pad_session_start(&framed).unwrap())
        .unwrap();
    (session, envelope_of(alice, ciphertext))
}

fn envelope_of(sender: &Device, ciphertext: Vec<u8>) -> Vec<u8> {
    Envelope {
        sender_identity: sender.account.identity().unwrap().public_key().unwrap(),
        sender_device: sender.account.device_id(),
        ciphertext,
    }
    .encode()
}

/// Bob's inbox and sessions table after he bound Alice's first message, and
/// Alice's session after she decrypted Bob's reply, so her next message is a
/// ratchet message. Bob's reply is sealed on the stored record (provenance
/// `0x01`: `Session::encrypt` does not read it, the sdk gate does).
fn established() -> (Device, Device, Inbox, MemorySessions, Session) {
    let alice = device(ALICE_SEED);
    let mut bob = device(BOB_SEED);
    let inbox = Inbox::with_prekeys(bob.private.take().unwrap(), clock());
    let mut sessions = MemorySessions::default();
    let mut seen = MemorySeen::default();
    let (mut at_alice, first) = first_message(&alice, &bob);
    let identity = bob.account.identity().unwrap();
    let bound = {
        let held = StoredSessions::new(
            &identity,
            bob.account.device_id(),
            bob.account.registration_id(),
            &sessions,
            clock(),
        );
        inbox
            .begin_first_message(
                &identity,
                bob.auth_key.public_key().unwrap(),
                &first,
                None,
                &held,
                &seen,
            )
            .unwrap()
            .bind(&alice.remote)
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
        bob.account.device_id(),
        bob.account.registration_id(),
        &alice.remote,
        stored,
        clock(),
    )
    .unwrap();
    let reply = at_bob.encrypt(b"reply").unwrap();
    at_alice.decrypt(&reply).unwrap();
    at_bob.commit_record(&mut sessions).unwrap();
    (alice, bob, inbox, sessions, at_alice)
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
            &alice.remote,
            &mut sessions,
            BlobSource::Mailbox,
        )
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"after the reply");
    assert_eq!(opened.spent_one_time_prekey, None);
    assert!(!opened.is_control());
    assert_eq!(opened.provenance(), SessionProvenance::BoundNotConfirmed);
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
        &alice.remote,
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
        &bob.remote,
        &mut sessions,
        BlobSource::Mailbox,
    );

    assert_eq!(refused.err(), Some(CoreError::SenderMismatch));
}

#[test]
fn an_unpadded_plaintext_on_the_established_path_is_refused() {
    let (alice, bob, inbox, mut sessions, mut at_alice) = established();
    let ciphertext = at_alice.encrypt(b"not padded").unwrap();
    let sealed = envelope_of(&alice, ciphertext);

    let refused = inbox.open_established(
        &bob.account,
        &sealed,
        &alice.remote,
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
            &alice.remote,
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
            &alice.remote,
            &mut sessions,
            BlobSource::Mailbox,
        )
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"after the fault");
}
