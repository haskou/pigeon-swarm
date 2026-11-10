// SPDX-License-Identifier: AGPL-3.0-only
//! The stored form of a session and its provenance through the public API (card
//! PS-483; ADR 0011 section 2.6, R1 to R3; ADR 0021 section 2.5): real PQXDH
//! sessions, real device lists and bundles, real grants. Only the sessions table
//! is an in-memory map, the port `pigeon-store` implements for `SQLCipher`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use std::cell::Cell;
use std::collections::HashMap;

use pigeon_crypto::error::CryptoError;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::secret_payload::SecretPayload;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::binding::{BindingError, SessionBinding};
use pigeon_crypto::session::first_message::{
    BoundFirstMessage, HeldSessions, ProvisionalSender, ReceiverDevice, UnboundFirstMessage,
};
use pigeon_crypto::session::provenance::SessionProvenance;
use pigeon_crypto::session::record::{
    ExportedSessionRecord, SessionRecordAddress, SessionRecordError, SessionRecordStore,
    SessionStoreFailure,
};
use pigeon_crypto::session::stored::StoredSessions;
use pigeon_crypto::write_grant::WriteGrant;
use pigeon_proto::identity_records::NetworkId;
use support::{Peer, SEED_V1, SEED_V2, SEED_V3, clock};
use zeroize::Zeroizing;

/// The sessions table: the rows of one device, keyed by device address (R1).
#[derive(Default)]
struct Table {
    rows: HashMap<String, Vec<u8>>,
    fail_reads: Cell<bool>,
    fail_writes: bool,
    reads: Cell<usize>,
}

impl SessionRecordStore for Table {
    fn read_record(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        self.reads.set(self.reads.get() + 1);
        if self.fail_reads.get() {
            return Err(SessionStoreFailure);
        }
        Ok(self
            .rows
            .get(address.as_str())
            .map(|bytes| ExportedSessionRecord::from_stored_bytes(Zeroizing::new(bytes.clone()))))
    }

    fn write_record(
        &mut self,
        address: &SessionRecordAddress,
        record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        if self.fail_writes {
            return Err(SessionStoreFailure);
        }
        self.rows
            .insert(address.as_str().to_owned(), record.to_vec());
        Ok(())
    }
}

impl Table {
    fn row_of(&self, device: &Peer) -> Vec<u8> {
        self.rows[SessionRecordAddress::of(&device.contact)
            .expect("address")
            .as_str()]
        .clone()
    }

    fn put_row_of(&mut self, device: &Peer, bytes: Vec<u8>) {
        let address = SessionRecordAddress::of(&device.contact).expect("address");
        self.rows.insert(address.as_str().to_owned(), bytes);
    }

    fn delete_row_of(&mut self, device: &Peer) {
        let address = SessionRecordAddress::of(&device.contact).expect("address");
        self.rows.remove(address.as_str());
    }
}

/// `owner`'s sessions in `table`, as a lookup of a receive.
fn stored<'a>(owner: &'a Peer, table: &'a Table) -> StoredSessions<'a> {
    StoredSessions::new(
        &owner.identity,
        owner.device_id,
        RegistrationId::generate(),
        table,
        clock(),
    )
}

/// `owner` imports the row of `peer` from bytes.
fn import(owner: &Peer, peer: &Peer, bytes: &[u8]) -> Result<Session, SessionRecordError> {
    Session::import_record(
        &owner.identity,
        owner.device_id,
        RegistrationId::generate(),
        &peer.contact,
        ExportedSessionRecord::from_stored_bytes(Zeroizing::new(bytes.to_vec())),
        clock(),
    )
}

/// `receiver`, holding `held`, opens and binds a first message of `sender`.
fn receive(
    receiver: &Peer,
    prekeys: &PrivatePrekeys,
    sender: &Peer,
    held: &dyn HeldSessions,
    ciphertext: &[u8],
) -> Result<BoundFirstMessage, BindingError> {
    let unbound = UnboundFirstMessage::open(
        ReceiverDevice::new(
            &receiver.identity,
            receiver.device_key.public_key().expect("public key"),
            prekeys,
        ),
        &ProvisionalSender::held(&sender.contact),
        held,
        ciphertext,
        clock(),
    )?;
    let binding = SessionBinding::from_bytes(&unbound.untrusted_plaintext()[..64])?;
    unbound.bind(&sender.contact, &binding)
}

/// A real grant, the secret these rules exist for, inside its payload.
fn grant_payload() -> SecretPayload {
    let mailbox_key = MailboxKey::generate_for_tests().expect("mailbox key");
    let write_key = MailboxWriteKey::generate_for_tests().expect("write key");
    let registration = MailboxRegistration::sign(
        &mailbox_key,
        1,
        &write_key.public_key().expect("public key"),
    )
    .expect("record");
    let network = NetworkId::new(b"public".to_vec()).expect("network id");
    let grant = WriteGrant::new(network, registration.mailbox_id(), &write_key, 1);
    let mut payload = SecretPayload::with_capacity(512).expect("payload");
    grant.append_to(&mut payload).expect("fits");
    payload
}

/// The two devices with Bob holding the session `bind` returned, `0x01`.
fn bound_exchange() -> (Peer, Peer, Session, Session) {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let (at_alice, at_bob, _) = alice.first_exchange(&bob, &published, b"hello");
    (alice, bob, at_alice, at_bob)
}

/// Bob's row of Alice, committed after a bind on an empty record, with Alice's
/// session and Bob's prekeys (no one-time prekey, so a message opens again).
struct StoredExchange {
    alice: Peer,
    bob: Peer,
    published: support::Published,
    at_alice: Session,
    table: Table,
}

fn stored_exchange() -> StoredExchange {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(false);
    let mut at_alice = alice.initiate_to(&bob, &published).expect("initiate");
    let first = alice.seal_first(&mut at_alice, b"hello");
    let mut table = Table::default();
    let mut bound = {
        let held = stored(&bob, &table);
        receive(&bob, &published.private, &alice, &held, &first).expect("binds")
    };
    bound.session.commit_record(&mut table).expect("commits");
    StoredExchange {
        alice,
        bob,
        published,
        at_alice,
        table,
    }
}

// The provenance gate (criterion 4).

#[test]
fn a_grant_payload_is_refused_on_a_bound_not_confirmed_session() {
    let (alice, _, _, mut at_bob) = bound_exchange();
    assert_eq!(at_bob.provenance(), SessionProvenance::BoundNotConfirmed);
    let mut table = Table::default();
    at_bob.commit_record(&mut table).expect("commits");
    let before = table.row_of(&alice);

    let refused = grant_payload().encrypt(&mut at_bob);

    assert_eq!(refused.err(), Some(CryptoError::SessionNotSendReady));
    assert_eq!(at_bob.provenance(), SessionProvenance::BoundNotConfirmed);
    at_bob.commit_record(&mut table).expect("commits");
    assert_eq!(table.row_of(&alice), before, "nothing was encrypted");

    // The control of that comparison: an encryption does move the record.
    at_bob.encrypt(b"not a secret").expect("encrypts");
    at_bob.commit_record(&mut table).expect("commits");
    assert_ne!(table.row_of(&alice), before);
}

#[test]
fn a_grant_payload_is_sent_after_the_device_list_confirms_the_session() {
    let (alice, _, mut at_alice, mut at_bob) = bound_exchange();
    let entry = alice.list.active_device(alice.device_id).expect("active");

    at_bob.confirm_send_ready(&entry).expect("confirms");

    assert_eq!(at_bob.provenance(), SessionProvenance::SendReady);
    let ciphertext = grant_payload().encrypt(&mut at_bob).expect("encrypts");
    let plaintext = at_alice.decrypt(&ciphertext).expect("alice opens");
    assert!(WriteGrant::parse(&plaintext).is_ok());
}

#[test]
fn a_session_started_from_a_verified_bundle_is_send_ready() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let session = alice.initiate_to(&bob, &bob.publish(true)).expect("start");
    assert_eq!(session.provenance(), SessionProvenance::SendReady);
}

#[test]
fn the_provenance_bytes_are_the_closed_list_of_the_adr() {
    assert_eq!(SessionProvenance::BoundNotConfirmed.byte(), 0x01);
    assert_eq!(SessionProvenance::SendReady.byte(), 0x02);
}

#[test]
fn another_key_under_the_same_id_does_not_confirm_the_session() {
    let (alice, _, _, mut at_bob) = bound_exchange();
    let new_holder = Peer::of(SEED_V1, alice.device_id.get());

    let refused = at_bob.confirm_send_ready(&new_holder.contact);

    assert_eq!(refused, Err(SessionRecordError::DeviceMismatch));
    assert_eq!(
        grant_payload().encrypt(&mut at_bob).err(),
        Some(CryptoError::SessionNotSendReady)
    );
}

#[test]
fn the_same_account_under_another_device_id_does_not_confirm_the_session() {
    let (alice, _, _, mut at_bob) = bound_exchange();
    let other_device = Peer::of(SEED_V1, alice.device_id.get() + 1);
    assert_eq!(
        at_bob.confirm_send_ready(&other_device.contact),
        Err(SessionRecordError::DeviceMismatch)
    );
    assert_eq!(at_bob.provenance(), SessionProvenance::BoundNotConfirmed);
}

#[test]
fn another_account_does_not_confirm_the_session() {
    let (_, _, _, mut at_bob) = bound_exchange();
    let stranger = Peer::of(SEED_V3, 1);
    assert_eq!(
        at_bob.confirm_send_ready(&stranger.contact),
        Err(SessionRecordError::DeviceMismatch)
    );
    assert_eq!(at_bob.provenance(), SessionProvenance::BoundNotConfirmed);
}

#[test]
fn a_session_with_no_state_cannot_be_confirmed() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let mut waiting = bob.accept_from(&alice, &published.private).expect("accept");

    assert_eq!(
        waiting.confirm_send_ready(&alice.contact),
        Err(SessionRecordError::NoSessionState)
    );
    assert_eq!(waiting.provenance(), SessionProvenance::BoundNotConfirmed);
}

#[test]
fn an_account_only_session_never_sends_a_grant_and_cannot_be_confirmed_or_exported() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let (public, _private) = bob.static_prekeys();
    let mut session = Session::initiate_with_registration_id(
        &alice.identity,
        alice.device_id,
        RegistrationId::generate(),
        &bob.account_id(),
        &public,
        clock(),
    )
    .expect("account-only start");

    assert_eq!(
        grant_payload().encrypt(&mut session).err(),
        Some(CryptoError::SessionNotSendReady)
    );
    assert_eq!(
        session.confirm_send_ready(&bob.contact),
        Err(SessionRecordError::DeviceMismatch)
    );
    assert_eq!(
        session.export_record().err(),
        Some(SessionRecordError::NotExportable)
    );
}

#[test]
fn a_new_holder_of_the_id_does_not_inherit_the_send_ready_byte_of_the_old_holder() {
    let bob = Peer::of(SEED_V2, 2);
    let old_holder = Peer::of(SEED_V1, 1);
    let new_holder = Peer::of(SEED_V1, 1);

    // Bob started a session with the old holder: its record is `0x02`.
    let for_old = old_holder.publish(true);
    let at_bob_old = bob.initiate_to(&old_holder, &for_old).expect("start");
    assert_eq!(at_bob_old.provenance(), SessionProvenance::SendReady);
    let held = vec![at_bob_old];

    // The new holder's first message opens on the old holder's record, and the
    // attached list changes the holder: the bound state starts from nothing.
    let published = bob.publish(true);
    let mut at_new = new_holder.initiate_to(&bob, &published).expect("start");
    let first = new_holder.seal_first(&mut at_new, b"I hold the id now");
    let unbound = UnboundFirstMessage::open(
        ReceiverDevice::new(
            &bob.identity,
            bob.device_key.public_key().expect("public key"),
            &published.private,
        ),
        &ProvisionalSender::held(&old_holder.contact),
        &held,
        &first,
        clock(),
    )
    .expect("opens");
    let binding = SessionBinding::from_bytes(&unbound.untrusted_plaintext()[..64]).expect("field");
    let bound = unbound.bind(&new_holder.contact, &binding).expect("binds");

    assert_eq!(
        bound.session.provenance(),
        SessionProvenance::BoundNotConfirmed
    );
}

#[test]
fn a_bound_state_on_a_bound_record_stays_not_confirmed() {
    let scene = stored_exchange();
    let mut at_alice = scene.at_alice;
    let second = scene.alice.seal_first(&mut at_alice, b"still no reply");
    let held = stored(&scene.bob, &scene.table);
    let bound = receive(
        &scene.bob,
        &scene.published.private,
        &scene.alice,
        &held,
        &second,
    )
    .expect("binds");
    assert_eq!(
        bound.session.provenance(),
        SessionProvenance::BoundNotConfirmed
    );
}

// Export and import (criterion 1).

#[test]
fn an_imported_session_takes_the_byte_of_its_record() {
    let mut scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    assert_eq!(row[0], 0x01);
    let mut imported = import(&scene.bob, &scene.alice, &row).expect("imports");
    assert_eq!(imported.provenance(), SessionProvenance::BoundNotConfirmed);
    assert_eq!(
        grant_payload().encrypt(&mut imported).err(),
        Some(CryptoError::SessionNotSendReady)
    );

    imported
        .confirm_send_ready(&scene.alice.contact)
        .expect("confirms");
    imported.commit_record(&mut scene.table).expect("commits");
    let row = scene.table.row_of(&scene.alice);
    assert_eq!(row[0], 0x02);
    let again = import(&scene.bob, &scene.alice, &row).expect("imports");
    assert_eq!(again.provenance(), SessionProvenance::SendReady);
}

#[test]
fn an_imported_session_continues_the_ratchet_on_both_sides() {
    let mut scene = stored_exchange();
    let mut at_bob =
        import(&scene.bob, &scene.alice, &scene.table.row_of(&scene.alice)).expect("imports");
    let reply = at_bob.encrypt(b"reply after a restart").expect("encrypts");
    at_bob.commit_record(&mut scene.table).expect("commits");
    assert_eq!(
        &**scene.at_alice.decrypt(&reply).expect("alice opens"),
        b"reply after a restart"
    );

    let answer = scene.at_alice.encrypt(b"answer").expect("encrypts");
    let mut at_bob =
        import(&scene.bob, &scene.alice, &scene.table.row_of(&scene.alice)).expect("imports");
    assert_eq!(&**at_bob.decrypt(&answer).expect("bob opens"), b"answer");
}

#[test]
fn a_session_started_here_still_binds_after_an_import() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let mut started = alice.initiate_to(&bob, &published).expect("start");
    let mut table = Table::default();
    started.commit_record(&mut table).expect("commits");

    let mut imported = import(&alice, &bob, &table.row_of(&bob)).expect("imports");
    let first = alice.seal_first(&mut imported, b"hello after a restart");

    let bound = receive(
        &bob,
        &published.private,
        &alice,
        &Vec::<Session>::new(),
        &first,
    )
    .expect("the binding verifies");
    assert_eq!(&bound.plaintext[64..], b"hello after a restart");
}

#[test]
fn import_refuses_a_record_without_a_valid_provenance_byte() {
    let scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    assert!(
        import(&scene.bob, &scene.alice, &[]).err() == Some(SessionRecordError::Refused),
        "an empty record has no byte"
    );
    for byte in (0_u8..=255).filter(|byte| !matches!(byte, 0x01 | 0x02)) {
        let mut tampered = row.clone();
        tampered[0] = byte;
        assert_eq!(
            import(&scene.bob, &scene.alice, &tampered).err(),
            Some(SessionRecordError::Refused),
            "byte {byte:#04x}"
        );
    }
    // The libsignal record alone, with no byte and no address field.
    assert_eq!(
        import(&scene.bob, &scene.alice, &row[131..]).err(),
        Some(SessionRecordError::Refused)
    );
}

#[test]
fn import_refuses_a_record_cut_at_any_field() {
    let scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    for length in [1, 2, 130, 131, 132, row.len() - 1] {
        assert_eq!(
            import(&scene.bob, &scene.alice, &row[..length]).err(),
            Some(SessionRecordError::Refused),
            "length {length}"
        );
    }
}

#[test]
fn import_refuses_trailing_bytes_after_the_record() {
    let scene = stored_exchange();
    let mut row = scene.table.row_of(&scene.alice);
    // A protobuf field the record does not have: it parses, and it would be a
    // second encoding of the same record.
    row.extend_from_slice(&[0x78, 0x01]);
    assert_eq!(
        import(&scene.bob, &scene.alice, &row).err(),
        Some(SessionRecordError::Refused)
    );
}

#[test]
fn a_record_is_refused_under_another_device_address() {
    let scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);

    let new_holder = Peer::of(SEED_V1, scene.alice.device_id.get());
    assert_eq!(
        import(&scene.bob, &new_holder, &row).err(),
        Some(SessionRecordError::Refused),
        "another key under the same id"
    );
    let other_id = Peer::of(SEED_V1, scene.alice.device_id.get() + 1);
    assert_eq!(
        import(&scene.bob, &other_id, &row).err(),
        Some(SessionRecordError::Refused),
        "another id of the same account"
    );
}

#[test]
fn a_record_is_refused_with_a_flipped_device_id_or_address_byte() {
    let scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    for index in [1, 2, 130] {
        let mut tampered = row.clone();
        tampered[index] ^= 0x01;
        assert_eq!(
            import(&scene.bob, &scene.alice, &tampered).err(),
            Some(SessionRecordError::Refused),
            "byte {index}"
        );
    }
}

#[test]
fn a_record_of_another_local_account_is_refused() {
    let scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    let carol = Peer::of(SEED_V3, scene.bob.device_id.get());
    assert_eq!(
        import(&carol, &scene.alice, &row).err(),
        Some(SessionRecordError::Refused)
    );
}

#[test]
fn a_session_with_no_state_exports_nothing() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let waiting = bob.accept_from(&alice, &published.private).expect("accept");
    assert_eq!(
        waiting.export_record().err(),
        Some(SessionRecordError::NotExportable)
    );
}

// One record per device address (criterion 2).

#[test]
fn every_device_address_is_its_own_row() {
    let holder = Peer::of(SEED_V1, 1);
    let new_holder = Peer::of(SEED_V1, 1);
    let sibling = Peer::of(SEED_V1, 2);
    let address = |peer: &Peer| {
        SessionRecordAddress::of(&peer.contact)
            .expect("address")
            .as_str()
            .to_owned()
    };
    assert_ne!(address(&holder), address(&new_holder));
    assert_ne!(address(&holder), address(&sibling));
    assert_eq!(address(&holder), address(&holder));
}

#[test]
fn a_prekey_message_with_no_valid_binding_leaves_the_stored_record_and_its_current_state_unchanged()
{
    let mut scene = stored_exchange();
    let before = scene.table.row_of(&scene.alice);

    // A genuine session-starting message of the same device, with a forged
    // binding field, against the record Bob holds.
    let mut at_alice = scene.at_alice;
    let pending = at_alice
        .session_binding(&scene.alice.device_key, &scene.alice.list)
        .expect("binding");
    let mut frame = [7_u8; 64].to_vec();
    frame.extend_from_slice(b"forged");
    let forged = pending.seal(&frame).expect("seals");

    {
        let held = stored(&scene.bob, &scene.table);
        let refused = receive(
            &scene.bob,
            &scene.published.private,
            &scene.alice,
            &held,
            &forged,
        );
        assert_eq!(refused.err(), Some(BindingError::Invalid));
    }
    assert_eq!(
        scene.table.row_of(&scene.alice),
        before,
        "the stored record"
    );

    // The current state is the one it was: the reply goes out on it and Alice,
    // whose state has moved on by one message only, opens it.
    let mut at_bob = import(&scene.bob, &scene.alice, &before).expect("imports");
    let reply = at_bob.encrypt(b"reply").expect("encrypts");
    assert_eq!(&**at_alice.decrypt(&reply).expect("opens"), b"reply");
    at_bob
        .commit_record(&mut scene.table)
        .expect("nothing moved");
}

#[test]
fn simultaneous_initiation_converges_on_one_two_way_session() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let (for_alice, for_bob) = (alice.publish(true), bob.publish(true));
    let mut alice_started = alice.initiate_to(&bob, &for_bob).expect("alice starts");
    let mut bob_started = bob.initiate_to(&alice, &for_alice).expect("bob starts");
    let (mut table_alice, mut table_bob) = (Table::default(), Table::default());
    alice_started
        .commit_record(&mut table_alice)
        .expect("commits");
    bob_started.commit_record(&mut table_bob).expect("commits");
    let from_alice = alice.seal_first(&mut alice_started, b"alice first");
    let from_bob = bob.seal_first(&mut bob_started, b"bob first");
    alice_started
        .commit_record(&mut table_alice)
        .expect("commits");
    bob_started.commit_record(&mut table_bob).expect("commits");

    let mut at_bob = {
        let held = stored(&bob, &table_bob);
        receive(&bob, &for_bob.private, &alice, &held, &from_alice).expect("binds")
    }
    .session;
    let mut at_alice = {
        let held = stored(&alice, &table_alice);
        receive(&alice, &for_alice.private, &bob, &held, &from_bob).expect("binds")
    }
    .session;
    at_bob.commit_record(&mut table_bob).expect("commits");
    at_alice.commit_record(&mut table_alice).expect("commits");

    // R2: each bound state entered a record that was already `0x02`, one record
    // per device address, and no fetch is needed before the first send.
    assert_eq!(table_alice.rows.len(), 1);
    assert_eq!(table_bob.rows.len(), 1);
    assert_eq!(table_alice.row_of(&bob)[0], 0x02);
    assert_eq!(table_bob.row_of(&alice)[0], 0x02);
    assert_eq!(at_alice.provenance(), SessionProvenance::SendReady);
    assert_eq!(at_bob.provenance(), SessionProvenance::SendReady);

    // Across a restart, as the store would hand them back: Alice's next message
    // picks the state, Bob opens it through his archived state, and both then
    // stay on it, a secret included.
    let mut at_alice = import(&alice, &bob, &table_alice.row_of(&bob)).expect("imports");
    let mut at_bob = import(&bob, &alice, &table_bob.row_of(&alice)).expect("imports");
    let a1 = at_alice.encrypt(b"alice second").expect("encrypts");
    assert_eq!(&**at_bob.decrypt(&a1).expect("opens"), b"alice second");
    let b1 = grant_payload()
        .encrypt(&mut at_bob)
        .expect("a grant may go");
    assert!(WriteGrant::parse(&at_alice.decrypt(&b1).expect("opens")).is_ok());
    let a2 = at_alice.encrypt(b"alice third").expect("encrypts");
    assert_eq!(&**at_bob.decrypt(&a2).expect("opens"), b"alice third");
}

#[test]
fn a_new_state_from_a_verified_bundle_makes_a_bound_record_send_ready() {
    let mut scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    let mut at_bob = import(&scene.bob, &scene.alice, &row).expect("imports");
    assert_eq!(at_bob.provenance(), SessionProvenance::BoundNotConfirmed);

    let for_alice = scene.alice.publish(true);
    at_bob
        .start_new_state(
            &scene.bob.identity,
            scene.bob.device_id,
            &scene.alice.contact,
            &for_alice.bundle,
            for_alice.one_time.as_ref(),
        )
        .expect("starts");

    assert_eq!(at_bob.provenance(), SessionProvenance::SendReady);
    at_bob.commit_record(&mut scene.table).expect("same row");
    assert_eq!(scene.table.row_of(&scene.alice)[0], 0x02);
    assert_eq!(
        at_bob.encrypt(b"needs a binding").err(),
        Some(CryptoError::BindingRequired)
    );
    let first = scene.bob.seal_first(&mut at_bob, b"from bob");
    // Alice opens it on her own record, which keeps the state she started.
    let held = vec![scene.at_alice];
    let bound = receive(&scene.alice, &for_alice.private, &scene.bob, &held, &first)
        .expect("the binding verifies");
    assert_eq!(&bound.plaintext[64..], b"from bob");
}

#[test]
fn a_new_state_for_another_device_changes_nothing() {
    let scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    let mut at_bob = import(&scene.bob, &scene.alice, &row).expect("imports");
    let new_holder = Peer::of(SEED_V1, scene.alice.device_id.get());
    let published = new_holder.publish(true);

    let refused = at_bob.start_new_state(
        &scene.bob.identity,
        scene.bob.device_id,
        &new_holder.contact,
        &published.bundle,
        published.one_time.as_ref(),
    );

    assert_eq!(refused, Err(CryptoError::InvalidBundle));
    assert_eq!(at_bob.provenance(), SessionProvenance::BoundNotConfirmed);
}

#[test]
fn a_new_state_needs_the_local_device_of_the_session() {
    let scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    let mut at_bob = import(&scene.bob, &scene.alice, &row).expect("imports");
    let for_alice = scene.alice.publish(true);
    let stranger = Peer::of(SEED_V3, 3);

    let refused = at_bob.start_new_state(
        &stranger.identity,
        stranger.device_id,
        &scene.alice.contact,
        &for_alice.bundle,
        for_alice.one_time.as_ref(),
    );

    assert_eq!(refused, Err(CryptoError::InvalidDeviceId));
    assert_eq!(at_bob.provenance(), SessionProvenance::BoundNotConfirmed);
}

// The commit and the lookup (criterion 3).

#[test]
fn an_update_between_open_and_commit_is_refused_and_not_lost() {
    let mut scene = stored_exchange();
    let mut at_alice = scene.at_alice;
    let second = scene
        .alice
        .seal_first(&mut at_alice, b"second before the reply");

    // Bob opens and binds the second message on the stored record...
    let mut late = {
        let held = stored(&scene.bob, &scene.table);
        receive(
            &scene.bob,
            &scene.published.private,
            &scene.alice,
            &held,
            &second,
        )
        .expect("binds")
    }
    .session;

    // ...and before the commit another path of the device sends on that record.
    let mut sender =
        import(&scene.bob, &scene.alice, &scene.table.row_of(&scene.alice)).expect("imports");
    let reply = sender.encrypt(b"sent in between").expect("encrypts");
    sender
        .commit_record(&mut scene.table)
        .expect("commits first");
    let advanced = scene.table.row_of(&scene.alice);

    assert_eq!(
        late.commit_record(&mut scene.table),
        Err(SessionRecordError::CommitConflict)
    );
    assert_eq!(
        scene.table.row_of(&scene.alice),
        advanced,
        "the update that came first stays"
    );
    assert_eq!(
        &**at_alice.decrypt(&reply).expect("opens"),
        b"sent in between"
    );

    // Opening again on what is stored now commits, and keeps both.
    let answer = at_alice.encrypt(b"answer").expect("a ratchet message");
    let mut at_bob = {
        let held = stored(&scene.bob, &scene.table);
        receive(
            &scene.bob,
            &scene.published.private,
            &scene.alice,
            &held,
            &second,
        )
        .expect("binds")
    }
    .session;
    at_bob.commit_record(&mut scene.table).expect("commits");
    assert_eq!(&**at_bob.decrypt(&answer).expect("opens"), b"answer");
}

#[test]
fn a_record_that_appears_after_the_open_is_not_overwritten() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(false);
    let mut at_alice = alice.initiate_to(&bob, &published).expect("initiate");
    let first = alice.seal_first(&mut at_alice, b"hello");
    let mut table = Table::default();
    let mut bound = {
        let held = stored(&bob, &table);
        receive(&bob, &published.private, &alice, &held, &first).expect("binds")
    }
    .session;

    let for_alice = alice.publish(false);
    let mut started = bob.initiate_to(&alice, &for_alice).expect("bob starts");
    started.commit_record(&mut table).expect("commits first");
    let row = table.row_of(&alice);

    assert_eq!(
        bound.commit_record(&mut table),
        Err(SessionRecordError::CommitConflict)
    );
    assert_eq!(table.row_of(&alice), row);
}

#[test]
fn a_commit_writes_nothing_when_the_stored_byte_moved() {
    let mut scene = stored_exchange();
    let mut at_alice = scene.at_alice;
    let second = scene.alice.seal_first(&mut at_alice, b"second");
    let mut late = {
        let held = stored(&scene.bob, &scene.table);
        receive(
            &scene.bob,
            &scene.published.private,
            &scene.alice,
            &held,
            &second,
        )
        .expect("binds")
    }
    .session;

    // R3 confirms in between: only the byte of the row moves.
    let mut confirming =
        import(&scene.bob, &scene.alice, &scene.table.row_of(&scene.alice)).expect("imports");
    confirming
        .confirm_send_ready(&scene.alice.contact)
        .expect("confirms");
    confirming.commit_record(&mut scene.table).expect("commits");
    assert_eq!(scene.table.row_of(&scene.alice)[0], 0x02);

    assert_eq!(
        late.commit_record(&mut scene.table),
        Err(SessionRecordError::CommitConflict),
        "a commit of `0x01` would move the byte back"
    );
    assert_eq!(scene.table.row_of(&scene.alice)[0], 0x02);
}

#[test]
fn a_session_commits_again_after_its_own_commit() {
    let mut scene = stored_exchange();
    let mut at_bob =
        import(&scene.bob, &scene.alice, &scene.table.row_of(&scene.alice)).expect("imports");
    at_bob.encrypt(b"one").expect("encrypts");
    at_bob.commit_record(&mut scene.table).expect("commits");
    at_bob.encrypt(b"two").expect("encrypts");
    at_bob
        .commit_record(&mut scene.table)
        .expect("commits again");
}

#[test]
fn a_refused_stored_record_counts_as_no_record_and_the_commit_replaces_it() {
    let mut scene = stored_exchange();
    let mut garbage = scene.table.row_of(&scene.alice);
    garbage[0] = 0x7f;
    scene.table.put_row_of(&scene.alice, garbage);

    let for_bob = &scene.published;
    let mut at_alice = scene.alice.initiate_to(&scene.bob, for_bob).expect("start");
    let first = scene.alice.seal_first(&mut at_alice, b"again");
    let mut bound = {
        let held = stored(&scene.bob, &scene.table);
        assert!(
            held.held_session(&scene.alice.contact)
                .expect("not a read failure")
                .is_none()
        );
        receive(&scene.bob, &for_bob.private, &scene.alice, &held, &first).expect("binds")
    }
    .session;

    assert_eq!(bound.provenance(), SessionProvenance::BoundNotConfirmed);
    bound.commit_record(&mut scene.table).expect("replaces it");
    assert_eq!(scene.table.row_of(&scene.alice)[0], 0x01);
}

#[test]
fn no_stored_record_is_an_empty_answer() {
    let bob = Peer::of(SEED_V2, 2);
    let alice = Peer::of(SEED_V1, 1);
    let table = Table::default();
    let held = stored(&bob, &table);
    assert!(
        held.held_session(&alice.contact)
            .expect("the read worked")
            .is_none()
    );
}

#[test]
fn a_read_failure_is_an_error_and_never_an_empty_answer() {
    let scene = stored_exchange();
    scene.table.fail_reads.set(true);
    let held = stored(&scene.bob, &scene.table);
    assert_eq!(
        held.held_session(&scene.alice.contact).err(),
        Some(CryptoError::SessionStoreFailed)
    );
}

#[test]
fn a_read_failure_makes_the_open_fail_and_changes_nothing() {
    let mut scene = stored_exchange();
    let before = scene.table.row_of(&scene.alice);
    let second = scene.alice.seal_first(&mut scene.at_alice, b"second");
    scene.table.fail_reads.set(true);
    let held = stored(&scene.bob, &scene.table);

    let refused = UnboundFirstMessage::open(
        ReceiverDevice::new(
            &scene.bob.identity,
            scene.bob.device_key.public_key().expect("public key"),
            &scene.published.private,
        ),
        &ProvisionalSender::held(&scene.alice.contact),
        &held,
        &second,
        clock(),
    );

    assert_eq!(refused.err(), Some(CryptoError::SessionStoreFailed));
    assert_eq!(scene.table.row_of(&scene.alice), before);
}

#[test]
fn a_store_failure_in_the_commit_is_an_error_and_the_session_can_retry() {
    let mut scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    let mut at_bob = import(&scene.bob, &scene.alice, &row).expect("imports");
    at_bob.encrypt(b"one").expect("encrypts");

    scene.table.fail_reads.set(true);
    assert_eq!(
        at_bob.commit_record(&mut scene.table),
        Err(SessionRecordError::StoreFailed)
    );
    scene.table.fail_reads.set(false);
    scene.table.fail_writes = true;
    assert_eq!(
        at_bob.commit_record(&mut scene.table),
        Err(SessionRecordError::StoreFailed)
    );
    assert_eq!(scene.table.row_of(&scene.alice), row);

    scene.table.fail_writes = false;
    at_bob.commit_record(&mut scene.table).expect("commits");
}

#[test]
fn each_row_is_read_once_for_one_open_and_bind() {
    let mut scene = stored_exchange();
    let second = scene.alice.seal_first(&mut scene.at_alice, b"second");
    scene.table.reads.set(0);
    let held = stored(&scene.bob, &scene.table);
    receive(
        &scene.bob,
        &scene.published.private,
        &scene.alice,
        &held,
        &second,
    )
    .expect("binds");
    assert_eq!(scene.table.reads.get(), 1, "the snapshot read at open");
}

#[test]
fn a_lookup_holds_the_rows_of_several_devices() {
    let mut scene = stored_exchange();
    let sibling = Peer::of(SEED_V1, 5);
    let for_sibling = sibling.publish(false);
    let mut started = scene
        .bob
        .initiate_to(&sibling, &for_sibling)
        .expect("start");
    started.commit_record(&mut scene.table).expect("commits");
    let stranger = Peer::of(SEED_V3, 1);
    scene.table.reads.set(0);

    let held = stored(&scene.bob, &scene.table);
    assert!(
        held.held_session(&stranger.contact)
            .expect("read")
            .is_none()
    );
    assert!(
        held.held_session(&scene.alice.contact)
            .expect("read")
            .is_some()
    );
    assert!(held.held_session(&sibling.contact).expect("read").is_some());
    assert!(
        held.held_session(&scene.alice.contact)
            .expect("read")
            .is_some()
    );
    assert_eq!(scene.table.reads.get(), 3);
}

// The ruling on the byte of a bound state (SL-RULE483, ADR 0011 section 2.6, R2).

/// R3 confirms Bob's row of Alice: the row is `0x02`.
fn confirm_the_row(scene: &mut StoredExchange) {
    let mut at_bob =
        import(&scene.bob, &scene.alice, &scene.table.row_of(&scene.alice)).expect("imports");
    at_bob
        .confirm_send_ready(&scene.alice.contact)
        .expect("confirms");
    at_bob.commit_record(&mut scene.table).expect("commits");
    assert_eq!(scene.table.row_of(&scene.alice)[0], 0x02);
}

/// `receiver` opens a first message of `signer` on the record of `provisional`
/// and binds it for `signer`: the attached list changed the holder.
fn receive_with_a_changed_holder(
    receiver: &Peer,
    prekeys: &PrivatePrekeys,
    provisional: &Peer,
    signer: &Peer,
    held: &Vec<Session>,
    first: &[u8],
) -> BoundFirstMessage {
    let unbound = UnboundFirstMessage::open(
        ReceiverDevice::new(
            &receiver.identity,
            receiver.device_key.public_key().expect("public key"),
            prekeys,
        ),
        &ProvisionalSender::held(&provisional.contact),
        held,
        first,
        clock(),
    )
    .expect("opens");
    let binding = SessionBinding::from_bytes(&unbound.untrusted_plaintext()[..64]).expect("field");
    unbound.bind(&signer.contact, &binding).expect("binds")
}

#[test]
fn a_bound_state_takes_the_byte_of_the_new_holders_record_when_the_list_changes_the_holder() {
    let bob = Peer::of(SEED_V2, 2);
    let old_holder = Peer::of(SEED_V1, 1);
    let new_holder = Peer::of(SEED_V1, 1);
    let published = bob.publish(false);

    // The record of the provisional holder is `0x02`, the bound holder's `0x01`.
    let for_old = old_holder.publish(false);
    let at_bob_old = bob.initiate_to(&old_holder, &for_old).expect("start");
    let mut at_new = new_holder.initiate_to(&bob, &published).expect("start");
    let first = new_holder.seal_first(&mut at_new, b"first");
    let at_bob_new = bob
        .open_first(&new_holder, &published.private, &Vec::new(), &first)
        .expect("binds")
        .session;
    assert_eq!(
        at_bob_new.provenance(),
        SessionProvenance::BoundNotConfirmed
    );
    let held = vec![at_bob_old, at_bob_new];
    let second = new_holder.seal_first(&mut at_new, b"second");
    let mut bound = receive_with_a_changed_holder(
        &bob,
        &published.private,
        &old_holder,
        &new_holder,
        &held,
        &second,
    );
    assert_eq!(
        bound.session.provenance(),
        SessionProvenance::BoundNotConfirmed,
        "the `0x02` of the old holder's record does not carry over"
    );
    assert_eq!(
        grant_payload().encrypt(&mut bound.session).err(),
        Some(CryptoError::SessionNotSendReady)
    );

    // And the other way round: `0x01` provisional, `0x02` bound.
    let mut from_old = old_holder.initiate_to(&bob, &published).expect("start");
    let from_old_first = old_holder.seal_first(&mut from_old, b"old");
    let at_bob_old = bob
        .open_first(
            &old_holder,
            &published.private,
            &Vec::new(),
            &from_old_first,
        )
        .expect("binds")
        .session;
    let for_new = new_holder.publish(false);
    let at_bob_new = bob.initiate_to(&new_holder, &for_new).expect("start");
    let held = vec![at_bob_old, at_bob_new];
    let third = new_holder.seal_first(&mut at_new, b"third");
    let bound = receive_with_a_changed_holder(
        &bob,
        &published.private,
        &old_holder,
        &new_holder,
        &held,
        &third,
    );
    assert_eq!(bound.session.provenance(), SessionProvenance::SendReady);
}

#[test]
fn a_peer_that_starts_again_on_a_send_ready_record_of_the_same_key_stays_send_ready() {
    let mut scene = stored_exchange();
    confirm_the_row(&mut scene);

    let mut again = scene
        .alice
        .initiate_to(&scene.bob, &scene.published)
        .expect("alice starts again");
    let first = scene.alice.seal_first(&mut again, b"a new state");
    let mut at_bob = {
        let held = stored(&scene.bob, &scene.table);
        receive(
            &scene.bob,
            &scene.published.private,
            &scene.alice,
            &held,
            &first,
        )
        .expect("binds")
    }
    .session;

    assert_eq!(at_bob.provenance(), SessionProvenance::SendReady);
    at_bob.commit_record(&mut scene.table).expect("commits");
    assert_eq!(scene.table.row_of(&scene.alice)[0], 0x02);
    let imported =
        import(&scene.bob, &scene.alice, &scene.table.row_of(&scene.alice)).expect("imports");
    assert_eq!(imported.provenance(), SessionProvenance::SendReady);
    let ciphertext = grant_payload().encrypt(&mut at_bob).expect("no R3 fetch");
    assert!(WriteGrant::parse(&again.decrypt(&ciphertext).expect("opens")).is_ok());
}

#[test]
fn a_session_starting_message_that_arrives_after_the_confirmation_keeps_the_record_send_ready() {
    let mut scene = stored_exchange();
    let delayed = scene.alice.seal_first(&mut scene.at_alice, b"delayed");
    confirm_the_row(&mut scene);

    let mut at_bob = {
        let held = stored(&scene.bob, &scene.table);
        receive(
            &scene.bob,
            &scene.published.private,
            &scene.alice,
            &held,
            &delayed,
        )
        .expect("binds")
    }
    .session;

    assert_eq!(at_bob.provenance(), SessionProvenance::SendReady);
    at_bob.commit_record(&mut scene.table).expect("commits");
    assert_eq!(
        scene.table.row_of(&scene.alice)[0],
        0x02,
        "nothing moves the byte back"
    );
}

/// The verified list of the account of `seed` where `new_key` holds `revoked`'s id.
fn list_that_revokes(seed: &[u8; 64], revoked: &Peer, new_holder: &Peer) -> VerifiedDeviceList {
    let seed = Seed::from_provisioning(seed).expect("canonical test seed");
    let identity = seed.identity().expect("identity");
    let identity_pq = seed.identity_pq().expect("pq identity");
    let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
    let revoked_key = revoked.device_key.public_key().expect("public key");
    let mut devices = DeviceSet::new();
    devices
        .add(revoked.device_id, revoked_key)
        .expect("free id");
    devices.revoke(&revoked_key).expect("revokes");
    devices
        .add(
            new_holder.device_id,
            new_holder.device_key.public_key().expect("public key"),
        )
        .expect("the id is free again");
    let bytes = signer.device_list(2, &devices).expect("signed list");
    VerifiedDeviceList::verify(&bytes, signer.keys(), None).expect("verifies")
}

#[test]
fn a_revoked_key_cannot_bind_a_new_state_into_its_send_ready_record() {
    let mut scene = stored_exchange();
    confirm_the_row(&mut scene);
    let row = scene.table.row_of(&scene.alice);

    // Bob's list now names another key for the id. The revoked holder, which has
    // not learned that, starts again with its own key.
    let new_holder = Peer::of(SEED_V1, scene.alice.device_id.get());
    let joined = list_that_revokes(SEED_V1, &scene.alice, &new_holder);
    let active = joined
        .active_device(scene.alice.device_id)
        .expect("an active holder");
    assert_eq!(active, new_holder.contact);
    let mut again = scene
        .alice
        .initiate_to(&scene.bob, &scene.published)
        .expect("the revoked holder starts again");
    let first = scene.alice.seal_first(&mut again, b"still me");

    let refused = {
        let held = stored(&scene.bob, &scene.table);
        let unbound = UnboundFirstMessage::open(
            ReceiverDevice::new(
                &scene.bob.identity,
                scene.bob.device_key.public_key().expect("public key"),
                &scene.published.private,
            ),
            &ProvisionalSender::held(&active),
            &held,
            &first,
            clock(),
        )
        .expect("it decrypts: nothing is bound yet");
        let binding =
            SessionBinding::from_bytes(&unbound.untrusted_plaintext()[..64]).expect("field");
        unbound.bind(&active, &binding).err()
    };

    assert_eq!(refused, Some(BindingError::Invalid));
    assert_eq!(scene.table.row_of(&scene.alice), row);
    assert_eq!(scene.table.rows.len(), 1, "no row for the new holder");
}

#[test]
fn a_commit_does_not_bring_back_a_record_deleted_by_a_revocation() {
    let mut scene = stored_exchange();
    confirm_the_row(&mut scene);
    let second = scene.alice.seal_first(&mut scene.at_alice, b"second");
    let mut late = {
        let held = stored(&scene.bob, &scene.table);
        receive(
            &scene.bob,
            &scene.published.private,
            &scene.alice,
            &held,
            &second,
        )
        .expect("binds")
    }
    .session;

    // The transaction that learns the revocation deletes the row (point 5).
    scene.table.delete_row_of(&scene.alice);

    assert_eq!(
        late.commit_record(&mut scene.table),
        Err(SessionRecordError::CommitConflict)
    );
    assert!(scene.table.rows.is_empty());
}

#[test]
fn a_commit_conflicts_when_the_stored_record_became_unimportable() {
    let mut scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    let mut at_bob = import(&scene.bob, &scene.alice, &row).expect("imports");
    let mut garbage = row;
    garbage[0] = 0x7f;
    scene.table.put_row_of(&scene.alice, garbage.clone());

    assert_eq!(
        at_bob.commit_record(&mut scene.table),
        Err(SessionRecordError::CommitConflict)
    );
    assert_eq!(scene.table.row_of(&scene.alice), garbage);
}

#[test]
fn a_confirmation_that_was_not_committed_is_lost_on_restart_and_refuses_the_grant() {
    let scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    let mut at_bob = import(&scene.bob, &scene.alice, &row).expect("imports");
    at_bob
        .confirm_send_ready(&scene.alice.contact)
        .expect("confirms");
    assert_eq!(at_bob.provenance(), SessionProvenance::SendReady);
    drop(at_bob);

    let mut after_restart = import(&scene.bob, &scene.alice, &row).expect("imports");

    assert_eq!(
        after_restart.provenance(),
        SessionProvenance::BoundNotConfirmed
    );
    assert_eq!(
        grant_payload().encrypt(&mut after_restart).err(),
        Some(CryptoError::SessionNotSendReady)
    );
}

#[test]
fn a_refused_new_state_leaves_the_record_and_its_byte_unchanged() {
    let mut scene = stored_exchange();
    let row = scene.table.row_of(&scene.alice);
    let mut at_bob = import(&scene.bob, &scene.alice, &row).expect("imports");
    let new_holder = Peer::of(SEED_V1, scene.alice.device_id.get());
    let for_new_holder = new_holder.publish(true);
    let for_alice = scene.alice.publish(true);
    let stranger = Peer::of(SEED_V3, 3);
    let mut non_canonical = for_alice.one_time.expect("a one-time prekey");
    non_canonical.public_key[32] |= 0x80;

    let another_device = at_bob.start_new_state(
        &scene.bob.identity,
        scene.bob.device_id,
        &new_holder.contact,
        &for_new_holder.bundle,
        for_new_holder.one_time.as_ref(),
    );
    let another_local = at_bob.start_new_state(
        &stranger.identity,
        stranger.device_id,
        &scene.alice.contact,
        &for_alice.bundle,
        for_alice.one_time.as_ref(),
    );
    let bundle_of_another_device = at_bob.start_new_state(
        &scene.bob.identity,
        scene.bob.device_id,
        &scene.alice.contact,
        &for_new_holder.bundle,
        for_new_holder.one_time.as_ref(),
    );

    let non_canonical_prekey = at_bob.start_new_state(
        &scene.bob.identity,
        scene.bob.device_id,
        &scene.alice.contact,
        &for_alice.bundle,
        Some(&non_canonical),
    );

    assert_eq!(non_canonical_prekey, Err(CryptoError::InvalidBundle));
    assert_eq!(another_device, Err(CryptoError::InvalidBundle));
    assert_eq!(another_local, Err(CryptoError::InvalidDeviceId));
    assert_eq!(bundle_of_another_device, Err(CryptoError::InvalidBundle));
    assert_eq!(at_bob.provenance(), SessionProvenance::BoundNotConfirmed);
    at_bob.commit_record(&mut scene.table).expect("commits");
    assert_eq!(scene.table.row_of(&scene.alice), row);
}

#[test]
fn a_new_state_keeps_the_older_states_of_the_record() {
    let mut scene = stored_exchange();
    let mut at_bob =
        import(&scene.bob, &scene.alice, &scene.table.row_of(&scene.alice)).expect("imports");
    let reply = at_bob.encrypt(b"reply").expect("encrypts");
    scene.at_alice.decrypt(&reply).expect("alice opens");
    let in_flight = scene.at_alice.encrypt(b"in flight").expect("encrypts");
    at_bob.commit_record(&mut scene.table).expect("commits");

    let for_alice = scene.alice.publish(false);
    at_bob
        .start_new_state(
            &scene.bob.identity,
            scene.bob.device_id,
            &scene.alice.contact,
            &for_alice.bundle,
            None,
        )
        .expect("starts");
    at_bob.commit_record(&mut scene.table).expect("commits");

    let mut after_restart =
        import(&scene.bob, &scene.alice, &scene.table.row_of(&scene.alice)).expect("imports");
    assert_eq!(
        &**after_restart.decrypt(&in_flight).expect("opens"),
        b"in flight",
        "through the archived state"
    );
}

#[test]
fn import_refuses_a_record_whose_remote_identity_is_not_the_addressed_account() {
    let mut scene = stored_exchange();
    let carol = Peer::of(SEED_V3, 3);
    let for_carol = carol.publish(false);
    let mut started = scene.bob.initiate_to(&carol, &for_carol).expect("start");
    started.commit_record(&mut scene.table).expect("commits");
    let row_of_carol = scene.table.row_of(&carol);
    assert!(
        import(&scene.bob, &carol, &row_of_carol).is_ok(),
        "the control: the record is sound under its own address"
    );

    // Carol's libsignal record under Alice's address field.
    let row_of_alice = scene.table.row_of(&scene.alice);
    let mut planted = row_of_carol;
    planted[1..131].copy_from_slice(&row_of_alice[1..131]);

    assert_eq!(
        import(&scene.bob, &scene.alice, &planted).err(),
        Some(SessionRecordError::Refused)
    );
}

#[test]
fn an_exported_record_round_trips_byte_for_byte_with_skipped_keys_and_archived_states() {
    let mut scene = stored_exchange();
    let mut at_bob =
        import(&scene.bob, &scene.alice, &scene.table.row_of(&scene.alice)).expect("imports");
    let reply = at_bob.encrypt(b"reply").expect("encrypts");
    scene.at_alice.decrypt(&reply).expect("alice opens");

    // A skipped message key: the second message is read first.
    let skipped = scene.at_alice.encrypt(b"skipped").expect("encrypts");
    let read = scene.at_alice.encrypt(b"read").expect("encrypts");
    at_bob.decrypt(&read).expect("bob opens");
    // An archived state: the state with that key leaves the current slot.
    let for_alice = scene.alice.publish(false);
    at_bob
        .start_new_state(
            &scene.bob.identity,
            scene.bob.device_id,
            &scene.alice.contact,
            &for_alice.bundle,
            None,
        )
        .expect("starts");
    at_bob.commit_record(&mut scene.table).expect("commits");
    let row = scene.table.row_of(&scene.alice);

    let mut imported = import(&scene.bob, &scene.alice, &row).expect("imports");
    imported.commit_record(&mut scene.table).expect("commits");

    assert_eq!(scene.table.row_of(&scene.alice), row);
    assert_eq!(&**imported.decrypt(&skipped).expect("opens"), b"skipped");
}
