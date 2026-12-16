// SPDX-License-Identifier: AGPL-3.0-only
//! The provisioning over real libsignal sessions (ADR 0025 §2.8.1 and §2.8.4):
//! a real seed and device list on the existing device, a real
//! temporary identity and signed linking bundle on the new device, real PQXDH
//! and the real CB1 binding. No doubles.

use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;

use super::error::ProvisioningError;
use super::initiator::ProvisioningSession;
use super::plaintext::{PROVISIONING_PLAINTEXT_BYTES, ProvisioningPlaintext};
use super::responder::{BoundProvisioning, UnboundProvisioning};
use crate::error::CryptoError;
use crate::identity_records::linking_bundle::target::VerifiedLinkingTarget;
use crate::identity_records::linking_bundle::temporary::{TemporaryIdentity, sign_linking_bundle};
use crate::mailbox_write_key::MailboxWriteKey;
use crate::registration_id::RegistrationId;
use crate::secret_payload::SecretPayload;
use crate::seed::Seed;
use crate::session::binding::{BindingError, Responder, SessionBinding};
use crate::session::fixture::{Party, SEED_A, SEED_B, clock};
use crate::session::provenance::SessionProvenance;
use crate::write_grant::{GrantNode, WriteGrant};

/// The creation time of the test bundles, in the fixture clock's year.
const CREATED_AT_MS: u64 = 1_700_000_000_000;

/// The frame of these tests: the 64-byte binding field followed by `text`,
/// as core's first-message frame starts with the binding.
pub(super) const BINDING_BYTES: usize = 64;

/// One invitation: the new device's temporary identity and the target the
/// existing device builds from its signed bundle.
pub(super) struct Invitation {
    temporary: TemporaryIdentity,
    pub(super) target: VerifiedLinkingTarget,
}

pub(super) fn invitation() -> Invitation {
    let temporary = TemporaryIdentity::generate(clock().as_ref()).expect("temporary identity");
    let bundle = sign_linking_bundle(&temporary, CREATED_AT_MS).expect("signed bundle");
    let target = VerifiedLinkingTarget::from_verified_bundle(&bundle).expect("target");
    Invitation { temporary, target }
}

pub(super) fn start(existing: &Party, target: &VerifiedLinkingTarget) -> ProvisioningSession {
    ProvisioningSession::start(
        &existing.identity,
        &existing.keys,
        existing.device_id,
        RegistrationId::generate(),
        target,
        clock(),
    )
    .expect("session")
}

/// Binds and seals `binding || text` as the provisioning of `session`.
fn seal(existing: &Party, session: &mut ProvisioningSession, text: &[u8]) -> Vec<u8> {
    let pending = session
        .bind(&existing.device_key, &existing.list)
        .expect("binding");
    let mut plaintext = ProvisioningPlaintext::new(BINDING_BYTES + text.len()).expect("fits");
    plaintext
        .extend_from_slice(pending.binding().as_bytes())
        .expect("room");
    plaintext.extend_from_slice(text).expect("room");
    pending.seal(plaintext).expect("sealed")
}

/// Seals `raw` as the whole plaintext of `session`'s first message, past the
/// provisioning writer: what a broken or hostile sender could send.
fn seal_raw(existing: &Party, session: &mut ProvisioningSession, raw: &[u8]) -> Vec<u8> {
    let ciphertext = session
        .session_for_tests()
        .session_binding(&existing.device_key, &existing.list)
        .expect("binding")
        .seal(raw)
        .expect("sealed");
    session.mark_sealed_for_tests();
    ciphertext
}

pub(super) fn open<'a>(
    invitation: &'a Invitation,
    existing: &Party,
    ciphertext: &[u8],
) -> Result<UnboundProvisioning<'a>, ProvisioningError> {
    UnboundProvisioning::open(
        &invitation.temporary,
        &existing.public(),
        &existing.claim(),
        existing.device_id,
        ciphertext,
        clock(),
    )
}

pub(super) fn binding_of(unbound: &UnboundProvisioning<'_>) -> SessionBinding {
    SessionBinding::from_bytes(&unbound.untrusted_frame()[..BINDING_BYTES]).expect("64 bytes")
}

/// Opens and binds a provisioning of `existing`, with the binding of its frame.
pub(super) fn receive(
    invitation: &Invitation,
    existing: &Party,
    ciphertext: &[u8],
) -> BoundProvisioning {
    let unbound = open(invitation, existing, ciphertext).expect("opens");
    let binding = binding_of(&unbound);
    unbound.bind(&existing.peer(), &binding).expect("binds")
}

fn grant_of(key: &MailboxWriteKey) -> WriteGrant {
    let network = NetworkId::new(b"public".to_vec()).expect("network id");
    WriteGrant::new(
        network,
        MailboxId::new([7; 32]),
        key,
        1,
        GrantNode::new(b"node-a").expect("node"),
    )
}

fn reply(text: &[u8]) -> SecretPayload {
    let mut payload = SecretPayload::with_capacity(text.len()).expect("capacity");
    payload.extend_from_slice(text).expect("room");
    payload
}

#[test]
fn a_provisioning_sealed_to_the_target_opens_and_binds_at_its_temporary_identity() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let ciphertext = seal(&existing, &mut session, b"payload");
    let bound = receive(&invitation, &existing, &ciphertext);
    assert_eq!(&bound.frame()[BINDING_BYTES..], b"payload");
    assert_eq!(bound.initiator(), &existing.contact);
    assert_eq!(
        bound.sender_identity_key(),
        &existing.identity.public_key().expect("public key")
    );
}

#[test]
fn the_seed_and_a_grant_written_by_their_exits_read_back_at_the_new_device() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let seed = Seed::from_provisioning(SEED_A).expect("seed");
    let grant_key = MailboxWriteKey::generate_for_tests().expect("write key");
    let grant = grant_of(&grant_key);
    let pending = session
        .bind(&existing.device_key, &existing.list)
        .expect("binding");
    let frame_length = BINDING_BYTES + 1 + grant.encoded_len();
    let mut plaintext = ProvisioningPlaintext::new(frame_length).expect("fits");
    plaintext
        .extend_from_slice(pending.binding().as_bytes())
        .expect("room");
    plaintext.extend_from_slice(&[1]).expect("room");
    seed.provision_into(&mut plaintext).expect("room");
    plaintext.append_grant(&grant).expect("room");
    let ciphertext = pending.seal(plaintext).expect("sealed");

    let mut bound = receive(&invitation, &existing, &ciphertext);
    let received = bound.take_seed().expect("canonical seed of the sender");
    let payload = &bound.frame()[BINDING_BYTES..];
    assert_eq!(payload[0], 1);
    // N5: the seed derives the identity libsignal authenticated.
    assert_eq!(
        &received
            .identity()
            .expect("identity")
            .public_key()
            .expect("public key"),
        bound.sender_identity_key()
    );
    let (received_grant, used) = WriteGrant::parse_prefix(&payload[1..]).expect("grant record");
    assert_eq!(used, payload.len() - 1, "the grant ends the frame");
    assert_eq!(
        received_grant.write_key().public_key().expect("public key"),
        grant_key.public_key().expect("public key")
    );
}

#[test]
fn a_provisioning_sealed_to_another_target_does_not_open() {
    let existing = Party::of(SEED_A, 1);
    let intended = invitation();
    let other = invitation();
    let mut session = start(&existing, &other.target);
    let ciphertext = seal(&existing, &mut session, b"payload");
    assert!(matches!(
        open(&intended, &existing, &ciphertext),
        Err(ProvisioningError::Crypto(CryptoError::InvalidBundle))
    ));
}

#[test]
fn a_binding_that_names_another_target_is_refused_at_bind() {
    // The message is sealed to the intended temporary identity, but the
    // binding names another target as its responder: decrypt-then-bind must
    // refuse it at `bind`. A `bind` that skips the verification fails this test.
    let existing = Party::of(SEED_A, 1);
    let intended = invitation();
    let other = invitation();
    let mut session = start(&existing, &intended.target);
    session
        .session_for_tests()
        .initiation
        .as_mut()
        .expect("started here")
        .responder = Responder::from(&other.target);
    let ciphertext = seal(&existing, &mut session, b"payload");
    let unbound = open(&intended, &existing, &ciphertext).expect("decrypts");
    let binding = binding_of(&unbound);
    assert_eq!(
        unbound.bind(&existing.peer(), &binding).err(),
        Some(ProvisioningError::Binding(BindingError::Invalid))
    );
}

#[test]
fn the_binding_of_another_provisioning_is_refused_at_bind() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut first = start(&existing, &invitation.target);
    let mut second = start(&existing, &invitation.target);
    let ciphertext = seal(&existing, &mut first, b"payload");
    let other_binding = SessionBinding::from_bytes(
        second
            .bind(&existing.device_key, &existing.list)
            .expect("binding")
            .binding()
            .as_bytes(),
    )
    .expect("64 bytes");
    let unbound = open(&invitation, &existing, &ciphertext).expect("decrypts");
    assert_eq!(
        unbound.bind(&existing.peer(), &other_binding).err(),
        Some(ProvisioningError::Binding(BindingError::Invalid))
    );
}

#[test]
fn a_provisioning_bound_to_another_device_than_its_sender_is_refused() {
    let existing = Party::of(SEED_A, 1);
    let stranger = Party::of(SEED_B, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let ciphertext = seal(&existing, &mut session, b"payload");
    let unbound = open(&invitation, &existing, &ciphertext).expect("decrypts");
    let binding = binding_of(&unbound);
    assert_eq!(
        unbound.bind(&stranger.peer(), &binding).err(),
        Some(ProvisioningError::Binding(BindingError::DeviceMismatch))
    );
}

#[test]
fn a_truncated_provisioning_does_not_open() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let ciphertext = seal(&existing, &mut session, b"payload");
    let truncated = &ciphertext[..ciphertext.len() - 1];
    assert!(matches!(
        open(&invitation, &existing, truncated),
        Err(ProvisioningError::Crypto(CryptoError::MalformedMessage))
    ));
}

#[test]
fn a_plaintext_under_the_unpad_floor_is_refused_after_decryption() {
    // A canonical 61 KiB padding of core, the next size down: valid for any
    // other first message, refused for the provisioning (ADR 0025 §2.8.1).
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let mut raw = vec![0; 61 * 1024];
    raw[0] = 1;
    let ciphertext = seal_raw(&existing, &mut session, &raw);
    assert!(matches!(
        open(&invitation, &existing, &ciphertext),
        Err(ProvisioningError::WrongPlaintextSize)
    ));
}

#[test]
fn a_frame_length_past_the_plaintext_is_refused_after_decryption() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let mut raw = vec![0; PROVISIONING_PLAINTEXT_BYTES];
    raw[0] = 1;
    raw[1..5].copy_from_slice(&258_044_u32.to_be_bytes());
    let ciphertext = seal_raw(&existing, &mut session, &raw);
    assert!(matches!(
        open(&invitation, &existing, &ciphertext),
        Err(ProvisioningError::PaddingLengthOutOfRange)
    ));
}

#[test]
fn the_provisioning_session_seals_one_message_only() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let _ = seal(&existing, &mut session, b"payload");
    assert!(matches!(
        session.bind(&existing.device_key, &existing.list),
        Err(ProvisioningError::AlreadySealed)
    ));
}

#[test]
fn a_frame_shorter_than_declared_is_not_sealed_and_the_session_may_seal_again() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let pending = session
        .bind(&existing.device_key, &existing.list)
        .expect("binding");
    let short = ProvisioningPlaintext::new(BINDING_BYTES).expect("fits");
    assert_eq!(
        pending.seal(short).err(),
        Some(ProvisioningError::FrameLengthMismatch)
    );
    let ciphertext = seal(&existing, &mut session, b"payload");
    let bound = receive(&invitation, &existing, &ciphertext);
    assert_eq!(&bound.frame()[BINDING_BYTES..], b"payload");
}

#[test]
fn no_reply_is_accepted_before_the_provisioning_is_sealed() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    assert_eq!(
        session.open_reply(b"anything").err(),
        Some(ProvisioningError::NotSealed)
    );
}

#[test]
fn the_reply_of_the_new_device_opens_once_at_the_existing_device() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let ciphertext = seal(&existing, &mut session, b"payload");
    let mut bound = receive(&invitation, &existing, &ciphertext);
    let answer = bound
        .seal_reply(&existing.list, &reply(b"confirmed"))
        .expect("R3 passes");
    assert!(!crate::session::starts_session(&answer).expect("readable"));
    assert_eq!(
        session.open_reply(&answer).expect("opens").as_slice(),
        b"confirmed"
    );
    assert_eq!(
        session.open_reply(&answer).err(),
        Some(ProvisioningError::AlreadyAnswered)
    );
}

#[test]
fn the_new_device_seals_one_reply_only() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let ciphertext = seal(&existing, &mut session, b"payload");
    let mut bound = receive(&invitation, &existing, &ciphertext);
    let _ = bound
        .seal_reply(&existing.list, &reply(b"confirmed"))
        .expect("R3 passes");
    assert_eq!(
        bound.seal_reply(&existing.list, &reply(b"again")).err(),
        Some(ProvisioningError::AlreadySealed)
    );
}

#[test]
fn no_reply_is_sealed_when_the_initiator_is_no_longer_the_active_holder() {
    // R3: the account's current list names another key for the id.
    let existing = Party::of(SEED_A, 1);
    let successor = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let ciphertext = seal(&existing, &mut session, b"payload");
    let mut bound = receive(&invitation, &existing, &ciphertext);
    assert_eq!(
        bound
            .seal_reply(&successor.list, &reply(b"confirmed"))
            .err(),
        Some(ProvisioningError::InitiatorNotActive)
    );
    assert!(
        bound
            .seal_reply(&existing.list, &reply(b"confirmed"))
            .is_ok(),
        "a refused R3 sends nothing and spends nothing"
    );
}

#[test]
fn a_session_starting_reply_is_refused_and_the_wait_goes_on() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let ciphertext = seal(&existing, &mut session, b"payload");
    let mut bound = receive(&invitation, &existing, &ciphertext);
    // A2: a `PreKeySignalMessage` never reaches the pending state.
    let mut other = start(&existing, &invitation.target);
    let session_starting = seal(&existing, &mut other, b"not a reply");
    assert_eq!(
        session.open_reply(&session_starting).err(),
        Some(ProvisioningError::Crypto(CryptoError::BindingRequired))
    );
    let answer = bound
        .seal_reply(&existing.list, &reply(b"confirmed"))
        .expect("R3 passes");
    assert_eq!(
        session.open_reply(&answer).expect("opens").as_slice(),
        b"confirmed"
    );
}

// The provenance of the two temporary sessions (ADR 0011 section 2.6, "New device
// (responder)" and "Existing device (initiator)").

#[test]
fn a_provisioning_session_is_send_ready_because_its_target_is_verified() {
    let existing = Party::of(SEED_A, 1);
    let session = start(&existing, &invitation().target);
    assert_eq!(session.provenance_for_tests(), SessionProvenance::SendReady);
}

#[test]
fn a_bound_provisioning_turns_send_ready_only_when_its_initiator_passes_r3() {
    let existing = Party::of(SEED_A, 1);
    let invitation = invitation();
    let mut session = start(&existing, &invitation.target);
    let ciphertext = seal(&existing, &mut session, b"provisioning");
    let mut bound = receive(&invitation, &existing, &ciphertext);
    assert_eq!(
        bound.provenance_for_tests(),
        SessionProvenance::BoundNotConfirmed
    );

    // The successor of the same id: R3 fails, and the byte does not move.
    let successor = Party::of(SEED_A, 1);
    assert_eq!(
        bound
            .seal_reply(&successor.list, &reply(b"confirmed"))
            .err(),
        Some(ProvisioningError::InitiatorNotActive)
    );
    assert_eq!(
        bound.provenance_for_tests(),
        SessionProvenance::BoundNotConfirmed
    );

    bound
        .seal_reply(&existing.list, &reply(b"confirmed"))
        .expect("R3 passes");
    assert_eq!(bound.provenance_for_tests(), SessionProvenance::SendReady);
}
