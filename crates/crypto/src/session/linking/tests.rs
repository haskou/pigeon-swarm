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

/// The padded plaintext of the refused reply (ADR 0025 section 9.7): the one
/// reply that needs no list.
fn refusal() -> SecretPayload {
    let mut bytes = vec![0x02, 0, 0, 0, 2];
    bytes.extend_from_slice(&[0; 11]);
    bytes.extend_from_slice(&super::REFUSED_REPLY_BODY);
    bytes.resize(1024, 0);
    let mut payload = SecretPayload::with_capacity(bytes.len()).expect("capacity");
    payload.extend_from_slice(&bytes).expect("room");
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
    let answer = bound.seal_refused_reply(&refusal()).expect("sealed");
    assert!(!crate::session::starts_session(&answer).expect("readable"));
    assert_eq!(
        session.open_reply(&answer).expect("opens").len(),
        1024,
        "the padded refusal"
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
    let _ = bound.seal_refused_reply(&refusal()).expect("sealed");
    assert_eq!(
        bound.seal_refused_reply(&refusal()).err(),
        Some(ProvisioningError::AlreadySealed)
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
    let answer = bound.seal_refused_reply(&refusal()).expect("sealed");
    assert_eq!(session.open_reply(&answer).expect("opens").len(), 1024);
}

// The provenance of the two temporary sessions (ADR 0011 section 2.6, "New device
// (responder)" and "Existing device (initiator)").

#[test]
fn a_provisioning_session_is_send_ready_because_its_target_is_verified() {
    let existing = Party::of(SEED_A, 1);
    let session = start(&existing, &invitation().target);
    assert_eq!(session.provenance_for_tests(), SessionProvenance::SendReady);
}

// The linking R3 on every answer and the two seals of the reply (ADR 0025
// section 9.7): `BoundProvisioning::decide_reply` decides on every answer of
// one rotation against the list the bound frame carries, the confirmed reply
// is sealed only with the confirmation it returns, and the refused reply only
// from its fixed padded body.

mod reply_r3 {
    use pigeon_directory_charter::DirectoryCharter;

    use super::super::REFUSED_REPLY_BODY;
    use super::{
        Invitation, Party, ProvisioningError, ProvisioningSession, SEED_A, SEED_B, SecretPayload,
        Seed, SessionProvenance, invitation, receive, reply, seal, start,
    };
    use crate::device::DeviceId;
    use crate::error::RecordError;
    use crate::identity_records::RecordSigner;
    use crate::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
    use crate::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};
    use crate::session::linking::responder::BoundProvisioning;
    use crate::session::send_ready::{R3Outcome, SendReadyConfirmation};
    use crate::work_count::{self, NO_WORK};

    /// The padded plaintext of a refused reply is exactly the smallest ratchet
    /// size (ADR 0025 section 9.7).
    const REFUSED_PADDED_BYTES: usize = 1024;

    /// The bytes before the body: padding version, length, fresh bytes.
    const RATCHET_HEADER_BYTES: usize = 16;

    /// A provisioning bound at the new device whose frame carries `carried`,
    /// as the first-message frame carries the sender's `DeviceList`.
    struct Linked {
        _invitation: Invitation,
        existing: Party,
        session: ProvisioningSession,
        bound: BoundProvisioning,
        carried: Vec<u8>,
    }

    /// The `DeviceList` of the account of `seed` with `devices` at `version`.
    fn signed_by(seed: &[u8; 64], version: u64, devices: &DeviceSet) -> Vec<u8> {
        let seed = Seed::from_provisioning(seed).expect("canonical test seed");
        RecordSigner::new(
            &seed.identity().expect("identity"),
            &seed.identity_pq().expect("pq identity"),
        )
        .expect("signer")
        .device_list(version, devices, &[])
        .expect("signed list")
    }

    /// A provisioning of device 1 of the account of `SEED_A` whose frame
    /// carries `carried_of(existing)`.
    fn linked_carrying(carried_of: impl FnOnce(&Party) -> Vec<u8>) -> Linked {
        let existing = Party::of(SEED_A, 1);
        let carried = carried_of(&existing);
        let invitation = invitation();
        let mut session = start(&existing, &invitation.target);
        let ciphertext = seal(&existing, &mut session, &carried);
        let bound = receive(&invitation, &existing, &ciphertext);
        Linked {
            _invitation: invitation,
            existing,
            session,
            bound,
            carried,
        }
    }

    /// The usual provisioning: the frame carries the sender's own list, in
    /// which the sender is the active holder of its id.
    fn linked() -> Linked {
        linked_carrying(|existing| signed_by(SEED_A, 1, existing.list.devices()))
    }

    /// Every answer `lists` of one rotation for the account of `party`.
    fn answers_of(party: &Party, lists: &[&[u8]], asked: AskedNodes) -> FetchedAnswers {
        let account = party.keys.account_id();
        let charter = DirectoryCharter::mint();
        let fetched = lists
            .iter()
            .map(|bytes| FetchedDeviceList::from_node(account, bytes.to_vec(), &charter))
            .collect();
        FetchedAnswers::from_node(account, fetched, asked, &charter).expect("one account")
    }

    fn decide(linked: &Linked, lists: &[&[u8]]) -> Result<R3Outcome, RecordError> {
        let answers = answers_of(&linked.existing, lists, AskedNodes::Every);
        linked
            .bound
            .decide_reply(&answers, &linked.carried, &linked.existing.keys)
    }

    fn confirmation(outcome: Result<R3Outcome, RecordError>) -> SendReadyConfirmation {
        match outcome.expect("decides") {
            R3Outcome::Confirmed(confirmation) => confirmation,
            other => panic!("expected a confirmation, got {other:?}"),
        }
    }

    /// The carried devices and one more at id 7, signed at `version`.
    fn with_one_more_device(linked: &Linked, version: u64) -> Vec<u8> {
        let mut devices = linked.existing.list.devices().clone();
        devices
            .add(
                DeviceId::new(7).expect("device id"),
                crate::mothers::device_auth_public_key(),
            )
            .expect("a free id");
        signed_by(SEED_A, version, &devices)
    }

    /// The padded refused reply written out from ADR 0025 section 9.7, then
    /// changed by `edit`: padding version 2, the length 2, 11 fresh bytes, the
    /// body, zeros up to 1 024 bytes.
    fn padded_refusal(edit: impl FnOnce(&mut Vec<u8>)) -> SecretPayload {
        let mut bytes = vec![0x02, 0, 0, 0, 2];
        bytes.extend_from_slice(&[0xA5; 11]);
        bytes.extend_from_slice(&REFUSED_REPLY_BODY);
        bytes.resize(REFUSED_PADDED_BYTES, 0);
        edit(&mut bytes);
        let mut payload = SecretPayload::with_capacity(bytes.len()).expect("capacity");
        payload.extend_from_slice(&bytes).expect("room");
        payload
    }

    #[test]
    fn the_refused_body_is_the_version_and_the_refused_kind() {
        assert_eq!(REFUSED_REPLY_BODY, [0x01, 0x02]);
    }

    #[test]
    fn the_carried_list_served_by_the_rotation_confirms_and_its_confirmation_seals_the_reply() {
        let mut linked = linked();
        let carried = linked.carried.clone();
        let confirmed = confirmation(decide(&linked, &[&carried, &carried]));
        assert_eq!(
            linked.bound.provenance_for_tests(),
            SessionProvenance::BoundNotConfirmed
        );

        let answer = linked
            .bound
            .seal_confirmed_reply(confirmed, &reply(b"confirmed"))
            .expect("sealed");

        assert_eq!(
            linked.bound.provenance_for_tests(),
            SessionProvenance::SendReady
        );
        assert_eq!(
            linked
                .session
                .open_reply(&answer)
                .expect("opens")
                .as_slice(),
            b"confirmed"
        );
    }

    #[test]
    fn a_fork_of_the_carried_list_from_any_node_gives_no_confirmation() {
        let linked = linked();
        let carried = linked.carried.clone();
        let fork = with_one_more_device(&linked, 1);
        assert_ne!(fork, carried);
        for lists in [[&carried, &fork], [&fork, &carried]] {
            let lists: Vec<&[u8]> = lists.iter().map(|bytes| bytes.as_slice()).collect();
            let outcome = decide(&linked, &lists);
            assert!(
                matches!(outcome, Ok(R3Outcome::NotConfirmed)),
                "{outcome:?}"
            );
        }
        assert_eq!(
            linked.bound.provenance_for_tests(),
            SessionProvenance::BoundNotConfirmed
        );
    }

    #[test]
    fn a_newer_list_that_revokes_the_initiator_names_another_holder() {
        let linked = linked();
        let carried = linked.carried.clone();
        let mut devices = linked.existing.list.devices().clone();
        devices
            .revoke(linked.existing.contact.key())
            .expect("listed");
        let revoking = signed_by(SEED_A, 2, &devices);
        for lists in [[&carried, &revoking], [&revoking, &carried]] {
            let lists: Vec<&[u8]> = lists.iter().map(|bytes| bytes.as_slice()).collect();
            let outcome = decide(&linked, &lists);
            assert!(
                matches!(outcome, Ok(R3Outcome::AnotherHolder)),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn carried_bytes_that_are_not_in_the_bound_frame_are_refused_before_any_signature() {
        // Another signing of the same list is a valid list of the account, but
        // not the list this provisioning carried: an older or a chosen list in
        // its place would move the floor of the decision.
        let linked = linked();
        let carried = linked.carried.clone();
        let elsewhere = signed_by(SEED_A, 1, linked.existing.list.devices());
        assert_ne!(elsewhere, carried);
        let answers = answers_of(&linked.existing, &[&carried], AskedNodes::Every);

        work_count::reset();
        let refused = linked
            .bound
            .decide_reply(&answers, &elsewhere, &linked.existing.keys);
        assert_eq!(work_count::take(), NO_WORK, "work before the refusal");
        assert_eq!(refused.err(), Some(RecordError::InvalidJoinState));
        // The control: the carried bytes decide.
        assert!(
            linked
                .bound
                .decide_reply(&answers, &carried, &linked.existing.keys)
                .is_ok()
        );
    }

    #[test]
    fn answers_or_keys_of_another_account_are_refused_before_any_work() {
        let linked = linked();
        let stranger = Party::of(SEED_B, 1);
        let strangers_list = signed_by(SEED_B, 1, stranger.list.devices());
        let strangers_answers = answers_of(&stranger, &[&strangers_list], AskedNodes::Every);
        let own_answers = answers_of(&linked.existing, &[&linked.carried], AskedNodes::Every);

        work_count::reset();
        let wrong_answers =
            linked
                .bound
                .decide_reply(&strangers_answers, &linked.carried, &linked.existing.keys);
        let wrong_keys = linked
            .bound
            .decide_reply(&own_answers, &linked.carried, &stranger.keys);
        assert_eq!(work_count::take(), NO_WORK, "work before the refusals");
        assert_eq!(wrong_answers.err(), Some(RecordError::WrongAccount));
        assert_eq!(wrong_keys.err(), Some(RecordError::WrongAccount));
    }

    #[test]
    fn a_carried_list_in_which_the_initiator_is_not_the_active_holder_is_refused() {
        // The frame carries a list that gives the initiator's id to another
        // key: it is not the list the initiator was bound from.
        let linked = linked_carrying(|_| {
            let successor = Party::of(SEED_A, 1);
            signed_by(SEED_A, 1, successor.list.devices())
        });
        let carried = linked.carried.clone();
        assert_eq!(
            decide(&linked, &[&carried]).err(),
            Some(RecordError::InvalidJoinState)
        );
    }

    #[test]
    fn a_rotation_stopped_early_gives_no_confirmation() {
        let linked = linked();
        let answers = answers_of(
            &linked.existing,
            &[&linked.carried],
            AskedNodes::StoppedEarly,
        );
        let outcome = linked
            .bound
            .decide_reply(&answers, &linked.carried, &linked.existing.keys);
        assert!(
            matches!(outcome, Ok(R3Outcome::NotConfirmed)),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_confirmation_made_for_another_device_does_not_seal_the_reply() {
        let mut linked = linked();
        let other = Party::of(SEED_B, 1);
        let other_bytes = signed_by(SEED_B, 1, other.list.devices());
        let held = VerifiedDeviceList::verify(&other_bytes, &other.keys, None).expect("verifies");
        let state = held.reload_state(&held).expect("state");
        let elsewhere = confirmation(SendReadyConfirmation::decide_answers(
            &answers_of(&other, &[&other_bytes], AskedNodes::Every),
            &held,
            &other_bytes,
            &state,
            &other.keys,
            &other.peer(),
        ));

        assert_eq!(
            linked
                .bound
                .seal_confirmed_reply(elsewhere, &reply(b"confirmed"))
                .err(),
            Some(ProvisioningError::InitiatorNotActive)
        );
        assert_eq!(
            linked.bound.provenance_for_tests(),
            SessionProvenance::BoundNotConfirmed
        );
        // Nothing was spent: the confirmation of this reply still seals it.
        let carried = linked.carried.clone();
        let own = confirmation(decide(&linked, &[&carried]));
        assert!(
            linked
                .bound
                .seal_confirmed_reply(own, &reply(b"confirmed"))
                .is_ok()
        );
    }

    #[test]
    fn the_refused_reply_seals_its_fixed_body_without_a_list() {
        let mut linked = linked();
        let answer = linked
            .bound
            .seal_refused_reply(&padded_refusal(|_| {}))
            .expect("sealed");
        let opened = linked.session.open_reply(&answer).expect("opens");
        assert_eq!(opened.len(), REFUSED_PADDED_BYTES);
        assert_eq!(
            &opened[RATCHET_HEADER_BYTES..RATCHET_HEADER_BYTES + REFUSED_REPLY_BODY.len()],
            &REFUSED_REPLY_BODY
        );
    }

    #[test]
    fn a_refused_seal_of_anything_but_the_refused_body_encrypts_nothing() {
        type Edit = fn(&mut Vec<u8>);
        let mut linked = linked();
        let edits: [(&str, Edit); 8] = [
            ("the confirmed kind", |bytes| bytes[17] = 0x01),
            ("padding version 1", |bytes| bytes[0] = 0x01),
            ("a length of 3", |bytes| bytes[4] = 3),
            ("another reply version", |bytes| bytes[16] = 0x02),
            ("a byte after the body", |bytes| bytes[18] = 0x01),
            ("a byte at the end", |bytes| {
                bytes[REFUSED_PADDED_BYTES - 1] = 0x01;
            }),
            ("a larger size", |bytes| {
                bytes.resize(2 * REFUSED_PADDED_BYTES, 0);
            }),
            ("a smaller size", |bytes| {
                bytes.truncate(REFUSED_PADDED_BYTES - 1);
            }),
        ];
        for (shape, edit) in edits {
            assert_eq!(
                linked.bound.seal_refused_reply(&padded_refusal(edit)).err(),
                Some(ProvisioningError::NotTheRefusedReply),
                "{shape}"
            );
            assert_eq!(
                linked.bound.provenance_for_tests(),
                SessionProvenance::BoundNotConfirmed,
                "{shape}"
            );
        }
        // A confirmed reply as the plain ratchet layout writes it: the
        // version, the kind, a 33-byte key and a grant count.
        let confirmed_shape = padded_refusal(|bytes| {
            bytes[4] = 36;
            bytes[17] = 0x01;
            bytes[18..51].fill(0x05);
        });
        assert_eq!(
            linked.bound.seal_refused_reply(&confirmed_shape).err(),
            Some(ProvisioningError::NotTheRefusedReply)
        );
        // Nothing was spent: the refusal itself still seals.
        assert!(
            linked
                .bound
                .seal_refused_reply(&padded_refusal(|_| {}))
                .is_ok()
        );
    }

    #[test]
    fn one_reply_of_either_kind_ends_the_sealing() {
        let mut confirmed_first = linked();
        let carried = confirmed_first.carried.clone();
        let confirmed = confirmation(decide(&confirmed_first, &[&carried]));
        confirmed_first
            .bound
            .seal_confirmed_reply(confirmed, &reply(b"confirmed"))
            .expect("sealed");
        assert_eq!(
            confirmed_first
                .bound
                .seal_refused_reply(&padded_refusal(|_| {}))
                .err(),
            Some(ProvisioningError::AlreadySealed)
        );

        let mut refused_first = linked();
        let carried = refused_first.carried.clone();
        let confirmed = confirmation(decide(&refused_first, &[&carried]));
        refused_first
            .bound
            .seal_refused_reply(&padded_refusal(|_| {}))
            .expect("sealed");
        assert_eq!(
            refused_first
                .bound
                .seal_confirmed_reply(confirmed, &reply(b"confirmed"))
                .err(),
            Some(ProvisioningError::AlreadySealed)
        );
    }
}
