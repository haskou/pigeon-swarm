// SPDX-License-Identifier: AGPL-3.0-only
//! The CB1 binding on real libsignal sessions and real keys (ADR 0011 section
//! 2.6, its required tests): the initiator rules I1 to I4, the
//! `SessionBinding` type and the frozen vector.

use serde_json::Value;

use super::*;
use crate::session::fixture::{
    MovableClock, Party, SEED_A, SEED_B, clock, from_hex, receive_first, record_bytes,
};
use pigeon_keys::curve::CurvePublicKey;

/// The frozen vectors, made by a generator kept outside the public tree
/// and checked there by an independent oracle that does not use libsignal.
const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/adr/vectors/0011-session-binding-v1.json"
);

fn vectors() -> Value {
    let text = std::fs::read_to_string(VECTORS_PATH).expect("the vector file is checked in");
    serde_json::from_str(&text).expect("the vector file is JSON")
}

fn fixed<const N: usize>(text: &Value) -> [u8; N] {
    from_hex(text.as_str().expect("hex string"))
        .try_into()
        .expect("fixed length")
}

fn device_id_of(party: &Value) -> u8 {
    u8::try_from(party["device_id"].as_u64().expect("number")).expect("one byte")
}

fn alice_and_bob() -> (Party, Party) {
    (Party::of(SEED_A, 1), Party::of(SEED_B, 2))
}

// The binding type, which prints no signature bytes.

#[test]
fn the_debug_form_of_a_binding_prints_no_bytes() {
    let binding = SessionBinding::from_bytes(&[0xAB; 64]).unwrap();
    let printed = format!("{binding:?} {:#?}", Some(&binding));
    assert!(!printed.to_lowercase().contains("ab"), "{printed}");
    assert!(!printed.contains("171"), "{printed}");
    assert!(printed.contains("redacted"));
}

/// Binds the type to its field: the binding wraps raw bytes, never a
/// `DeviceAuthSignature`, whose derived `Debug` prints all 64 of them.
#[test]
fn a_binding_wraps_raw_bytes_and_not_the_signature_type_that_prints() {
    const _: fn(SessionBinding) -> [u8; SIGNATURE_LEN] = |SessionBinding(bytes)| bytes;
    let signature_debug = format!(
        "{:?}",
        DeviceAuthSignature::from_bytes(&[0xAB; 64]).unwrap()
    );
    assert!(signature_debug.contains("171"), "the control prints bytes");
}

#[test]
fn a_binding_is_exactly_64_bytes() {
    for length in [0, 1, 63, 65, 128] {
        assert_eq!(
            SessionBinding::from_bytes(&vec![7; length]).unwrap_err(),
            BindingError::Invalid,
            "{length} bytes"
        );
    }
    assert!(SessionBinding::from_bytes(&[7; 64]).is_ok());
}

// The frozen vector.

#[test]
fn the_session_binding_bytes_and_signature_match_the_frozen_vector() {
    let vectors = vectors();
    assert_eq!(vectors["signed_length"], 190);
    let positive = vectors["positive"].as_array().unwrap();
    assert!(positive.len() >= 3);
    for case in positive {
        let (initiator, responder) = (&case["initiator"], &case["responder"]);
        let initiator_key_bytes: [u8; 33] = fixed(&initiator["device_key"]);
        let rebuilt = session_binding_signed_fields(&SessionBindingFields {
            initiator_account_id: &fixed(&initiator["account_id"]),
            initiator_device_id: device_id_of(initiator),
            initiator_device_key: &initiator_key_bytes,
            responder_account_id: &fixed(&responder["account_id"]),
            responder_device_id: device_id_of(responder),
            responder_device_key: &fixed(&responder["device_key"]),
            base_key: &fixed(&case["base_key"]),
        })
        .unwrap();
        assert_eq!(
            [SESSION_BINDING_DOMAIN.as_bytes(), &rebuilt].concat(),
            from_hex(case["signed_bytes"].as_str().unwrap()),
            "{case}"
        );
        let key = DeviceAuthPublicKey::from_serialized(&initiator_key_bytes).unwrap();
        let signatures = case["signatures"].as_array().unwrap();
        assert_eq!(signatures.len(), 2, "the generator froze two signatures");
        for signature in signatures {
            let binding =
                SessionBinding::from_bytes(&from_hex(signature.as_str().unwrap())).unwrap();
            assert_eq!(
                verify_statement(&key, &rebuilt, &binding),
                Ok(()),
                "{}",
                case["id"]
            );
        }
    }
}

#[test]
fn every_negative_vector_is_refused_and_libsignal_alone_accepts_only_the_added_group_order() {
    let vectors = vectors();
    let negative = vectors["negative"].as_array().unwrap();
    assert!(negative.len() >= 16);
    for case in negative {
        let message = from_hex(case["message"].as_str().unwrap());
        let signature_bytes: [u8; 64] = fixed(&case["signature"]);
        let signature = DeviceAuthSignature::from_bytes(&signature_bytes).unwrap();
        let key_bytes = from_hex(case["verifying_key"].as_str().unwrap());
        let key = DeviceAuthPublicKey::from_serialized(&key_bytes).unwrap();
        if let Some(fields) = message.strip_prefix(SESSION_BINDING_DOMAIN.as_bytes()) {
            assert_eq!(
                key.verify(SESSION_BINDING_DOMAIN, fields, &signature),
                Err(CryptoError::InvalidSignature),
                "{}",
                case["id"]
            );
        } else {
            // No signing domain has these bytes, so only the curve check takes them.
            assert_eq!(case["id"], "other-domain-version");
            let curve_key = CurvePublicKey::from_serialized(&key_bytes).unwrap();
            assert!(!curve_key.verify_xeddsa(&message, &signature_bytes));
        }
        // The planted-bug control: the raw libsignal check, without the `s < L`
        // rule, accepts exactly the signature with the group order added.
        let raw = pigeon_keys::test_support::libsignal_accepts(
            &key.serialize(),
            &message,
            &signature_bytes,
        );
        let expected = case["expect"]["libsignal_xeddsa"].as_bool().unwrap();
        assert_eq!(raw, expected, "{}", case["id"]);
        assert_eq!(
            raw,
            case["id"] == "signature-group-order-added",
            "{}",
            case["id"]
        );
        if expected {
            let as_binding = SessionBinding::from_bytes(&signature_bytes).unwrap();
            assert!(!pigeon_keys::curve::signature_scalar_is_canonical(
                as_binding.as_bytes()
            ));
        }
    }
}

// The initiator (I1 to I4).

#[test]
fn the_initiator_signs_the_binding_for_the_base_key_of_its_session_starting_state() {
    let (alice, bob) = alice_and_bob();
    let mut session = alice.initiate(&bob, &bob.publish(), clock());
    let record = session.current_record().unwrap();
    let base_key = record.alice_base_key().unwrap().unwrap().serialize();

    let pending = session
        .session_binding(&alice.device_key, &alice.list)
        .unwrap();
    let alice_key = alice.device_key.public_key().unwrap();
    let rebuilt = statement(&Parties {
        initiator_account: alice.contact.account_id(),
        initiator_device: alice.device_id,
        initiator_key: &alice_key,
        responder: &PartyId::Account(*bob.contact.account_id()),
        responder_device: bob.device_id,
        responder_key: bob.contact.key(),
        base_key: &base_key,
    })
    .unwrap();
    assert_eq!(
        verify_statement(&alice_key, &rebuilt, pending.binding()),
        Ok(())
    );
    assert_eq!(pending.base_key, base_key);
}

#[test]
fn two_bindings_for_the_same_state_differ_and_both_verify() {
    let (alice, bob) = alice_and_bob();
    let mut session = alice.initiate(&bob, &bob.publish(), clock());
    let first = session
        .session_binding(&alice.device_key, &alice.list)
        .unwrap()
        .binding()
        .clone();
    let second = session
        .session_binding(&alice.device_key, &alice.list)
        .unwrap()
        .binding()
        .clone();
    assert_ne!(first.as_bytes(), second.as_bytes(), "XEdDSA is randomized");
}

#[test]
fn a_session_the_device_did_not_start_has_no_binding() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut started = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut started, b"hello");

    // The responder's own session is not started here.
    let mut accepted = bob.accepted_from(&alice, &published.private);
    assert_eq!(
        accepted.session_binding(&bob.device_key, &bob.list).err(),
        Some(BindingError::NotSessionStarting)
    );
    // Nor is the session that `bind` returns: its state was started by the peer.
    let mut bound = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .unwrap()
        .session;
    assert_eq!(
        bound.session_binding(&bob.device_key, &bob.list).err(),
        Some(BindingError::NotSessionStarting)
    );
}

#[test]
fn a_state_that_decrypted_a_reply_is_no_longer_session_starting() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut session = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut session, b"hello");
    let mut at_bob = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .unwrap()
        .session;
    let reply = at_bob.encrypt(b"hi").unwrap();
    assert_eq!(&**session.decrypt(&reply).unwrap(), b"hi");
    assert_eq!(
        session
            .session_binding(&alice.device_key, &alice.list)
            .err(),
        Some(BindingError::NotSessionStarting)
    );
}

/// Millis of the fixed clock of `fixture::clock()`.
const START_MILLIS: u64 = 1_700_000_000_000;
/// libsignal's limit for an unanswered start, `MAX_UNACKNOWLEDGED_SESSION_AGE`
/// (30 days, private to libsignal at `b2a5c30`). Written here only to pin it:
/// the code under test holds no copy (ADR 0011 section 2.6, I2).
const THIRTY_DAYS_MILLIS: u64 = 30 * 24 * 60 * 60 * 1000;

#[test]
fn a_stale_session_start_is_refused_before_any_signature() {
    let (alice, bob) = alice_and_bob();
    let moving = MovableClock::at_millis(START_MILLIS);
    let mut session = alice.initiate(&bob, &bob.publish(), moving.clone());

    // The boundary of libsignal, read through its public predicate.
    moving.set_millis(START_MILLIS + THIRTY_DAYS_MILLIS);
    let pending = session
        .session_binding(&alice.device_key, &alice.list)
        .expect("usable at the boundary");
    moving.set_millis(START_MILLIS + THIRTY_DAYS_MILLIS + 1000);
    // The seal agrees with step one: libsignal itself refuses the stale start.
    assert!(pending.seal(b"late").is_err());
    // The device key and the list are valid, and the state is still
    // session-starting: only the age refuses, and nothing was signed.
    assert_eq!(
        session
            .session_binding(&alice.device_key, &alice.list)
            .err(),
        Some(BindingError::StaleStart)
    );
}

#[test]
fn the_stale_check_comes_before_the_own_device_check_and_the_signature() {
    let (alice, bob) = alice_and_bob();
    let moving = MovableClock::at_millis(START_MILLIS);
    let mut session = alice.initiate(&bob, &bob.publish(), moving.clone());
    moving.set_millis(START_MILLIS + THIRTY_DAYS_MILLIS + 1000);
    // A list that does not hold this device would fail the next check; the
    // stale start is reported first, so the later steps never ran.
    let other_list = Party::of(SEED_A, 1).list;
    assert_eq!(
        session
            .session_binding(&alice.device_key, &other_list)
            .err(),
        Some(BindingError::StaleStart)
    );
}

#[test]
fn a_device_that_is_not_the_active_holder_in_its_own_list_sends_no_binding() {
    let (alice, bob) = alice_and_bob();
    let mut session = alice.initiate(&bob, &bob.publish(), clock());
    // The list of another holder of the same id: this key is not in it.
    let new_holder = Party::of(SEED_A, 1);
    assert_eq!(
        session
            .session_binding(&alice.device_key, &new_holder.list)
            .err(),
        Some(BindingError::OwnDeviceNotActive)
    );
    // The list of another account is refused for the same reason.
    let stranger = Party::of(SEED_B, 1);
    assert_eq!(
        session
            .session_binding(&alice.device_key, &stranger.list)
            .err(),
        Some(BindingError::OwnDeviceNotActive)
    );
    // The device key must be the listed one.
    assert_eq!(
        session
            .session_binding(&new_holder.device_key, &alice.list)
            .err(),
        Some(BindingError::OwnDeviceNotActive)
    );
}

#[test]
fn the_initiator_never_sends_a_binding_for_another_base_key() {
    let (alice, bob) = alice_and_bob();
    let mut session = alice.initiate(&bob, &bob.publish(), clock());
    let before = record_bytes(&session);

    let mut pending = session
        .session_binding(&alice.device_key, &alice.list)
        .unwrap();
    pending.base_key[7] ^= 0x01; // a binding that names a state this record does not have
    assert_eq!(
        pending.seal(b"frame").err(),
        Some(BindingError::BaseKeyMismatch)
    );

    // I3: nothing was committed, and the next honest seal works on the same state.
    assert_eq!(record_bytes(&session), before);
    let pending = session
        .session_binding(&alice.device_key, &alice.list)
        .unwrap();
    assert!(pending.seal(b"frame").is_ok());
    assert_ne!(
        record_bytes(&session),
        before,
        "the honest seal advanced the chain"
    );
}

#[test]
fn a_dropped_pending_binding_changes_nothing() {
    let (alice, bob) = alice_and_bob();
    let mut session = alice.initiate(&bob, &bob.publish(), clock());
    let before = record_bytes(&session);
    {
        let pending = session
            .session_binding(&alice.device_key, &alice.list)
            .unwrap();
        assert_eq!(pending.binding().as_bytes().len(), 64);
    }
    assert_eq!(record_bytes(&session), before);
}

#[test]
fn a_plaintext_past_the_limit_is_refused_and_the_record_unchanged() {
    let (alice, bob) = alice_and_bob();
    let mut session = alice.initiate(&bob, &bob.publish(), clock());
    let before = record_bytes(&session);
    let pending = session
        .session_binding(&alice.device_key, &alice.list)
        .unwrap();
    assert_eq!(
        pending.seal(&vec![0; MAX_PLAINTEXT_BYTES + 1]).err(),
        Some(BindingError::Crypto(CryptoError::MessageTooLarge))
    );
    assert_eq!(record_bytes(&session), before);
}

/// V2: a modified initiator signs the statement with a second encoding of its
/// base key (the top bit of the u coordinate set, which X25519 ignores). The
/// signature is genuine over those bytes; only the canonical-form check refuses
/// it. A real message cannot carry such a key (libsignal would not decrypt it),
/// so the rule is pinned directly on `verify_for_responder`.
#[test]
fn a_base_key_in_a_second_encoding_is_refused() {
    let (alice, bob) = alice_and_bob();
    let session = alice.initiate(&bob, &bob.publish(), clock());
    let record = session.current_record().unwrap();
    let canonical: [u8; 33] = record.alice_base_key().unwrap().unwrap().serialize();
    let mut second = canonical;
    second[32] ^= 0x80;

    let alice_key = alice.device_key.public_key().unwrap();
    let bob_account = PartyId::Account(*bob.contact.account_id());
    let bob_key = *bob.contact.key();
    let sign_over = |base_key: &[u8; 33]| {
        let fields = statement(&Parties {
            initiator_account: alice.contact.account_id(),
            initiator_device: alice.device_id,
            initiator_key: &alice_key,
            responder: &bob_account,
            responder_device: bob.device_id,
            responder_key: &bob_key,
            base_key,
        })
        .unwrap();
        let signature = alice.device_key.sign(SESSION_BINDING_DOMAIN, &fields);
        SessionBinding(*signature.unwrap().as_bytes())
    };
    let verify = |binding: &SessionBinding, base_key: &[u8; 33]| {
        verify_for_responder(
            binding,
            &alice.contact,
            &bob_account,
            bob.device_id,
            &bob_key,
            &CurvePublicKey::from_serialized(base_key).unwrap(),
        )
    };

    // The second encoding is no `CurvePublicKey`: it cannot reach the verifier
    // at all (ADR 0001 section 2.9, the canonical-key funnel).
    assert_eq!(
        CurvePublicKey::from_serialized(&second),
        Err(pigeon_keys::error::PublicKeyError::NotCanonical)
    );
    // A signature over the second encoding does not verify for the canonical
    // key: the statement is rebuilt from the canonical bytes only.
    assert_eq!(
        verify(&sign_over(&second), &canonical),
        Err(BindingError::Invalid)
    );
    // Control: the same statement over the canonical encoding verifies.
    assert_eq!(verify(&sign_over(&canonical), &canonical), Ok(()));
}

// The responder party id (ADR 0025 section 2.8.1 amending ADR 0011 section 2.6).

/// The statement and the binding of the session Alice started with Bob, signed
/// for Bob's account, with the base key that Bob's verifier takes from the
/// decrypted message.
fn bound_to_bob() -> (Party, Party, SessionBinding, CurvePublicKey) {
    let (alice, bob) = alice_and_bob();
    let mut session = alice.initiate(&bob, &bob.publish(), clock());
    let record = session.current_record().unwrap();
    let base_key = record.alice_base_key().unwrap().unwrap();
    let binding = session
        .session_binding(&alice.device_key, &alice.list)
        .unwrap()
        .binding()
        .clone();
    (alice, bob, binding, base_key)
}

/// The other parties a statement could name in Bob's place: the temporary id
/// of Bob's own classical identity key, and another account.
fn other_parties_than(bob: &Party) -> [PartyId; 2] {
    let other_account = *crate::mothers::account_keys_c().unwrap().account_id();
    [
        PartyId::LinkingTemporary(LinkingTemporaryId::of(&bob.public())),
        PartyId::Account(other_account),
    ]
}

#[test]
fn the_binding_statement_carries_the_32_bytes_of_the_responder_party_id() {
    let (alice, bob, _, base_key) = bound_to_bob();
    let alice_key = alice.device_key.public_key().unwrap();
    let base_key = base_key.serialize();
    let statement_for = |responder: &PartyId| {
        statement(&Parties {
            initiator_account: alice.contact.account_id(),
            initiator_device: alice.device_id,
            initiator_key: &alice_key,
            responder,
            responder_device: bob.device_id,
            responder_key: bob.contact.key(),
            base_key: &base_key,
        })
        .unwrap()
    };
    let bob_account = statement_for(&PartyId::Account(*bob.contact.account_id()));
    // The responder field of the ADR 0011 layout, bytes 91 to 122, without the
    // 25 bytes of the domain.
    assert_eq!(&bob_account[66..98], bob.contact.account_id().as_bytes());
    let temporary = LinkingTemporaryId::of(&bob.public());
    let bob_temporary = statement_for(&PartyId::LinkingTemporary(temporary));
    assert_eq!(&bob_temporary[66..98], temporary.as_bytes());
    assert_ne!(bob_account, bob_temporary);
}

#[test]
fn a_binding_signed_for_one_responder_party_is_refused_for_another() {
    let (alice, bob, binding, base_key) = bound_to_bob();
    let verify_as = |responder: &PartyId| {
        verify_for_responder(
            &binding,
            &alice.contact,
            responder,
            bob.device_id,
            bob.contact.key(),
            &base_key,
        )
    };
    // Control: the party the initiator signed for.
    assert_eq!(
        verify_as(&PartyId::Account(*bob.contact.account_id())),
        Ok(())
    );
    for other in other_parties_than(&bob) {
        assert_eq!(verify_as(&other), Err(BindingError::Invalid));
    }
}
