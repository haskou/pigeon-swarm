// SPDX-License-Identifier: AGPL-3.0-only
//! The node side of device linking, tests first (PS-610, ADR 0025): the
//! publish of a temporary `LinkingBundle` (§2.6.1), the order of its checks
//! (structure, time, requester, key forms, lookups, caps, signatures), the
//! forgeries a node must refuse (§2.3, §2.6.2) and the fetch of §2.6.4.
//!
//! Every bundle is signed by a real `TemporaryIdentity` through
//! `sign_linking_bundle`; a forgery splices the real signatures of a second
//! `TemporaryIdentity` into the bytes of the first or edits bytes of a real
//! bundle, the only forgeries there are without the identity private key. No
//! stub verifier, no hand-made signature.
//!
//! The retry, lifetime, close and private-mode cases are in
//! `linking_lifecycle.rs`; the byte-level wire cases in `linking_wire.rs`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use common::{
    intro_node::{IntroNode, denied},
    linking::{
        BUNDLE_SIGNATURE_AT, CREATED_AT_WINDOW_MS, CURVE_KEY_FIELDS, DEVICE_AT, IDENTITY_AT,
        INVITATION_WINDOW_MS, Invitation, KYBER_PREKEY_AT, KYBER_PREKEY_SIGNATURE_AT,
        SIGNATURE_FIELDS, SIGNED_PREKEY_AT, SIGNED_PREKEY_SIGNATURE_AT, VERSION_AT, advance_ms,
        assert_nothing_bound, blobs_of, fetch, fetched_bundle, now_ms, publish, publish_as,
        publish_from, read, read_challenge, read_with, splice, with_byte, with_curve_point,
        with_malleated_scalar, with_registration_id_bytes,
    },
    records::{Account, Device},
};
use libp2p::PeerId;
use pigeon_crypto::identity_records::linking_bundle::temporary::sign_linking_bundle;
use pigeon_node::{
    connection_gate::{PrefixLengths, SourcePrefix},
    mailbox_v1::Peers,
};
use pigeon_proto::mailbox_v1::{ErrorCode, Request, Response, limits::LINKING_BUNDLE_BYTES};

/// The registration id range of ADR 0025 §2.6.1 step 3.
const MIN_REGISTRATION_ID: u32 = 1;
const MAX_REGISTRATION_ID: u32 = 0x3FFC;

/// `u = p + 1` for `p = 2^255 - 19`: a non-canonical encoding of the point
/// with `u = 1` (ADR 0001 §2.9, "x >= p").
const NON_CANONICAL_POINT: [u8; 32] = {
    let mut point = [0xFF; 32];
    point[0] = 0xEE;
    point[31] = 0x7F;
    point
};

/// `u = 1`: a canonical encoding of a point of small order (a torsion point).
const TORSION_POINT: [u8; 32] = {
    let mut point = [0; 32];
    point[0] = 1;
    point
};

fn invalid() -> Response {
    Response::Error(ErrorCode::Invalid)
}

fn quota() -> Response {
    Response::Error(ErrorCode::QuotaExceeded)
}

#[test]
fn a_published_bundle_is_fetched_by_its_derived_account_within_the_invitation_window() {
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    assert_eq!(
        publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    // The last millisecond of the invitation window (ADR 0025 §2.6.3).
    advance_ms(&node, INVITATION_WINDOW_MS - 1);
    let fetched = fetched_bundle(&node, &invitation.temporary_id());
    assert_eq!(fetched.as_bytes(), invitation.bytes());
}

#[test]
fn a_bundle_with_a_bundle_signature_of_another_identity_is_denied_and_binds_nothing() {
    let node = IntroNode::new(&[]);
    let victim = Invitation::now(&node);
    let attacker = Invitation::now(&node);
    let forged = splice(victim.bytes(), attacker.bytes(), BUNDLE_SIGNATURE_AT);
    // ADR 0025 §2.6.1 step 12: the bundle signature under the identity key.
    assert_eq!(publish(&node, &forged), denied());
    assert_nothing_bound(&node, &victim);
    // Control: the refusal was the foreign signature, not the setup.
    assert_eq!(
        publish(&node, victim.bytes()),
        Response::PublishLinkingBundle
    );
}

#[test]
fn a_bundle_with_a_signed_prekey_signature_of_another_identity_is_denied_and_binds_nothing() {
    let node = IntroNode::new(&[]);
    let victim = Invitation::now(&node);
    let attacker = Invitation::now(&node);
    let forged = splice(victim.bytes(), attacker.bytes(), SIGNED_PREKEY_SIGNATURE_AT);
    // The bundle signature covers this field, so the first of the three checks
    // already fails; a signature over the changed part needs the identity key.
    assert_eq!(publish(&node, &forged), denied());
    assert_nothing_bound(&node, &victim);
    // Control: the refusal was the foreign signature, not the setup.
    assert_eq!(
        publish(&node, victim.bytes()),
        Response::PublishLinkingBundle
    );
}

#[test]
fn a_bundle_with_a_kyber_prekey_signature_of_another_identity_is_denied_and_binds_nothing() {
    let node = IntroNode::new(&[]);
    let victim = Invitation::now(&node);
    let attacker = Invitation::now(&node);
    let forged = splice(victim.bytes(), attacker.bytes(), KYBER_PREKEY_SIGNATURE_AT);
    // As above: the bundle signature covers the Kyber signature field.
    assert_eq!(publish(&node, &forged), denied());
    assert_nothing_bound(&node, &victim);
    // Control: the refusal was the foreign signature, not the setup.
    assert_eq!(
        publish(&node, victim.bytes()),
        Response::PublishLinkingBundle
    );
}

#[test]
fn a_bundle_signed_for_another_account_than_the_derived_one_binds_neither_account() {
    // A4: the signature covers `domain || account || bytes` for the account of
    // the identity key that signed. Swapping the identity key for another real
    // one leaves a real signature over a different account than the node
    // derives, so the hash of the key and the signed account disagree.
    let node = IntroNode::new(&[]);
    let signer = Invitation::now(&node);
    let other = Invitation::now(&node);
    let mut forged = *signer.bytes();
    forged[IDENTITY_AT..IDENTITY_AT + 33]
        .copy_from_slice(&other.bytes()[IDENTITY_AT..IDENTITY_AT + 33]);
    assert_eq!(publish(&node, &forged), denied());
    assert_nothing_bound(&node, &signer);
    assert_nothing_bound(&node, &other);
    // Control: the honest bundle of the signer is accepted.
    assert_eq!(
        publish(&node, signer.bytes()),
        Response::PublishLinkingBundle
    );
}

#[test]
fn a_bundle_naming_the_identity_key_of_a_stored_account_is_denied_and_its_custodian_queue_stays_its_own()
 {
    // A4 with a victim: the attacker puts a stored account's identity key in
    // its own bundle. It cannot sign for that key, so step 12 refuses it and no
    // binding for the victim's queue exists; the custodian key alone reads it.
    let node = IntroNode::new(&[]);
    let (alice, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&alice, &device);
    let attacker = Invitation::now(&node);
    let mut forged = *attacker.bytes();
    forged[IDENTITY_AT..IDENTITY_AT + 33].copy_from_slice(&alice.identity_public_key_bytes());
    assert_eq!(publish(&node, &forged), denied());
    // The attacker's temporary key reads nothing of the victim's queue.
    let reader = PeerId::random();
    let victim_account = alice.id();
    let nonce = read_challenge(&node, &reader, &victim_account);
    let proof = attacker
        .temporary
        .sign_intro_read(&node.peer.to_bytes(), &nonce)
        .unwrap();
    assert_eq!(
        read_with(&node, &reader, &victim_account, *proof.as_bytes(), nonce),
        denied()
    );
    // The custodian key reads it.
    let nonce = read_challenge(&node, &reader, &victim_account);
    let proof = alice.intro_read_proof(&device, 1, &node.peer, &nonce);
    assert_eq!(
        blobs_of(&read_with(&node, &reader, &victim_account, proof, nonce)),
        0
    );
}

#[test]
fn a_non_canonical_or_torsion_curve_key_is_invalid_and_binds_nothing() {
    // A5, for the identity key, the device authentication key and the signed
    // prekey (ADR 0025 §2.6.1 step 7, ADR 0001 §2.9). The bundle was signed
    // before the edit, so only the key-form check can answer INVALID: the
    // signature check would answer DENIED.
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    // Nine refusals pass step 6, so each comes from its own source prefix:
    // one prefix holds a burst of five (ADR 0025 §2.6.6).
    let mut prefix = 100;
    for at in CURVE_KEY_FIELDS {
        let mut high_bit_alias = [0; 32];
        high_bit_alias.copy_from_slice(&invitation.bytes()[at + 1..at + 33]);
        high_bit_alias[31] |= 0x80;
        for (name, point) in [
            ("x >= p", NON_CANONICAL_POINT),
            ("torsion", TORSION_POINT),
            ("high bit set on the real key", high_bit_alias),
        ] {
            let forged = with_curve_point(invitation.bytes(), at, point);
            prefix += 1;
            assert_eq!(
                publish_as(&node, prefix, &forged),
                invalid(),
                "{name} at offset {at}"
            );
        }
    }
    assert_nothing_bound(&node, &invitation);
    // Control: the unedited bundle is accepted.
    assert_eq!(
        publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
}

#[test]
fn a_scalar_shifted_by_the_group_order_in_any_signature_is_denied_and_binds_nothing() {
    // A6: `s + L` is the same point equation with a non-canonical scalar; the
    // signature check refuses `s >= L` (ADR 0025 §2.6.1 step 12).
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    for at in SIGNATURE_FIELDS {
        let forged = with_malleated_scalar(invitation.bytes(), at);
        assert_ne!(&forged, invitation.bytes());
        assert_eq!(publish(&node, &forged), denied(), "signature at {at}");
    }
    assert_nothing_bound(&node, &invitation);
    // Control: the unedited bundle is accepted.
    assert_eq!(
        publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
}

#[test]
fn other_bytes_for_a_live_account_are_denied_and_the_original_is_still_fetched() {
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    assert_eq!(
        publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    // Same temporary identity, other bytes: the created_at re-signed. Step 10
    // of ADR 0025 §2.6.1 refuses it before any signature, so the live bundle
    // keeps its bytes and its lifetime.
    let other = sign_linking_bundle(&invitation.temporary, now_ms(&node) + 1).unwrap();
    assert_eq!(publish(&node, other.as_bytes()), denied());
    let fetched = fetched_bundle(&node, &invitation.temporary_id());
    assert_eq!(fetched.as_bytes(), invitation.bytes());
}

#[test]
fn a_created_at_at_either_end_of_the_window_is_accepted() {
    let node = IntroNode::new(&[]);
    let now = now_ms(&node);
    // ADR 0025 §2.6.1 step 4: the window is inclusive.
    for created_at_ms in [now - CREATED_AT_WINDOW_MS, now + CREATED_AT_WINDOW_MS] {
        let invitation = Invitation::at(node.clock.as_ref(), created_at_ms);
        assert_eq!(
            publish(&node, invitation.bytes()),
            Response::PublishLinkingBundle,
            "created_at_ms = {created_at_ms}"
        );
    }
}

#[test]
fn a_created_at_one_millisecond_past_the_window_is_timestamp_refused_with_the_node_time() {
    let node = IntroNode::new(&[]);
    let now = now_ms(&node);
    // One below the start and one past the end of ADR 0025 §2.6.1 step 4.
    for created_at_ms in [
        now - CREATED_AT_WINDOW_MS - 1,
        now + CREATED_AT_WINDOW_MS + 1,
    ] {
        let invitation = Invitation::at(node.clock.as_ref(), created_at_ms);
        assert_eq!(
            publish(&node, invitation.bytes()),
            Response::TimestampRefused { node_time_ms: now },
            "created_at_ms = {created_at_ms}"
        );
        assert_nothing_bound(&node, &invitation);
    }
}

#[test]
fn the_operator_window_of_sixty_seconds_narrows_the_created_at_window_to_sixty_seconds() {
    // ND2: `--put-replay-window-secs` sets W; the spec's 300 s is its ceiling.
    let node = IntroNode::new(&["--put-replay-window-secs", "60"]);
    let now = now_ms(&node);
    for created_at_ms in [now - 60_000, now + 60_000] {
        let invitation = Invitation::at(node.clock.as_ref(), created_at_ms);
        assert_eq!(
            publish(&node, invitation.bytes()),
            Response::PublishLinkingBundle,
            "created_at_ms = {created_at_ms}"
        );
    }
    for created_at_ms in [now - 60_001, now + 60_001] {
        let invitation = Invitation::at(node.clock.as_ref(), created_at_ms);
        assert_eq!(
            publish(&node, invitation.bytes()),
            Response::TimestampRefused { node_time_ms: now },
            "created_at_ms = {created_at_ms}"
        );
    }
}

#[test]
fn a_source_prefix_accepts_a_second_live_bundle_and_refuses_a_third() {
    let node = IntroNode::new(&[]);
    let first = Invitation::now(&node);
    let second = Invitation::now(&node);
    let third = Invitation::now(&node);
    // Holding 0 live bundles.
    assert_eq!(
        publish(&node, first.bytes()),
        Response::PublishLinkingBundle
    );
    // Holding 1: ADR 0025 §2.6.1 step 11 admits it.
    assert_eq!(
        publish(&node, second.bytes()),
        Response::PublishLinkingBundle
    );
    // Holding 2: the per-prefix cap of ADR 0025 §2.6.6.
    assert_eq!(publish(&node, third.bytes()), quota());
    assert_nothing_bound(&node, &third);
}

#[test]
fn a_third_bundle_with_a_bad_signature_is_quota_exceeded_not_denied() {
    // A28: the cap is read before any signature is verified, so a full prefix
    // pays no verification for a forgery (ADR 0025 §2.6.1 steps 11 and 12).
    let node = IntroNode::new(&[]);
    for _ in 0..2 {
        let live = Invitation::now(&node);
        assert_eq!(publish(&node, live.bytes()), Response::PublishLinkingBundle);
    }
    let victim = Invitation::now(&node);
    let attacker = Invitation::now(&node);
    let forged = splice(victim.bytes(), attacker.bytes(), BUNDLE_SIGNATURE_AT);
    assert_eq!(publish(&node, &forged), quota());
}

#[test]
fn two_addresses_of_one_prefix_share_the_cap_and_another_prefix_does_not() {
    // A29: the prefix is what the connection gate cut (IPv4 /32, IPv6 /56 by
    // default, ADR 0014 §2.7).
    let lengths = PrefixLengths::new(32, 56).unwrap();
    // The first 56 bits are `2001:db8:1:ab`; the rest of the fourth group is
    // host bits.
    let first_address = lengths.of_ip("2001:db8:1:ab00::1".parse().unwrap());
    let second_address = lengths.of_ip("2001:db8:1:abff::2".parse().unwrap());
    assert_eq!(first_address, second_address, "one /56");
    let other_56 = lengths.of_ip("2001:db8:2::1".parse().unwrap());
    let v4 = lengths.of_ip("192.0.2.1".parse().unwrap());
    assert_ne!(first_address, other_56);

    let node = IntroNode::new(&[]);
    for source in [first_address, second_address] {
        let invitation = Invitation::now(&node);
        assert_eq!(
            publish_from(&node, Some(source), invitation.bytes()),
            Response::PublishLinkingBundle
        );
    }
    let third = Invitation::now(&node);
    assert_eq!(
        publish_from(&node, Some(first_address), third.bytes()),
        quota()
    );
    assert_eq!(
        publish_from(&node, Some(other_56), third.bytes()),
        Response::PublishLinkingBundle
    );
    let fourth = Invitation::now(&node);
    assert_eq!(
        publish_from(&node, Some(v4), fourth.bytes()),
        Response::PublishLinkingBundle
    );
}

#[test]
fn a_connection_without_a_source_prefix_is_denied_and_leaves_no_state() {
    // A32: dialed, in-memory and relayed connections have no prefix (ADR 0025
    // §2.6.1 step 5, fail closed).
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    assert_eq!(publish_from(&node, None, invitation.bytes()), denied());
    assert_nothing_bound(&node, &invitation);
    // Control: the same bundle from a prefix is a fresh publish.
    assert_eq!(
        publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
}

#[test]
fn a_peer_with_replica_treatment_gets_no_exemption_from_the_publish_checks() {
    // A33: replica treatment is a property of `Put`; the linking checks do not
    // read it (ADR 0025 §2.6.1).
    let node = IntroNode::new(&[]);
    let send = |source: Option<SourcePrefix>, bytes: &[u8; LINKING_BUNDLE_BYTES]| {
        let remote = PeerId::random();
        node.mailbox.handle(
            Peers {
                local: &node.peer,
                remote: &remote,
                source,
                replica_treatment: true,
            },
            &Request::PublishLinkingBundle(pigeon_proto::mailbox_v1::LinkingBundleBytes::new(
                *bytes,
            )),
        )
    };
    let first = Invitation::now(&node);
    let second = Invitation::now(&node);
    let third = Invitation::now(&node);
    assert_eq!(send(None, first.bytes()), denied());
    let forged = splice(first.bytes(), second.bytes(), BUNDLE_SIGNATURE_AT);
    assert_eq!(send(Some(SourcePrefix::V4(9)), &forged), denied());
    assert_eq!(
        send(Some(SourcePrefix::V4(9)), first.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(
        send(Some(SourcePrefix::V4(9)), second.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(send(Some(SourcePrefix::V4(9)), third.bytes()), quota());
}

#[test]
fn a_registration_id_outside_one_to_three_f_f_c_is_invalid() {
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    // ADR 0025 §2.6.1 step 3, before any key work and any signature.
    for registration_id in [0, MAX_REGISTRATION_ID + 1] {
        let bytes = with_registration_id_bytes(invitation.bytes(), registration_id);
        assert_eq!(
            publish(&node, &bytes),
            invalid(),
            "registration_id = {registration_id:#06x}"
        );
    }
}

#[test]
fn a_registration_id_at_either_end_of_the_range_is_not_invalid() {
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    // The bytes below are unsigned at the changed value, so step 12 of ADR
    // 0025 §2.6.1 refuses them: `DENIED` here means step 3 admitted the
    // registration id, `INVALID` would mean it did not. The accepted side with
    // real signed bundles is `a_real_bundle_at_either_end_of_the_registration_id_range_is_accepted`.
    for registration_id in [MIN_REGISTRATION_ID, MAX_REGISTRATION_ID] {
        let bytes = with_registration_id_bytes(invitation.bytes(), registration_id);
        assert_eq!(
            publish(&node, &bytes),
            denied(),
            "registration_id = {registration_id:#06x}"
        );
    }
}

#[test]
fn a_real_bundle_at_either_end_of_the_registration_id_range_is_accepted() {
    // B10, accepted side: bundles signed for real at the chosen registration id
    // (the `test-support` builder of PS-611), published and fetched back.
    let node = IntroNode::new(&[]);
    for registration_id in [MIN_REGISTRATION_ID, MAX_REGISTRATION_ID] {
        let invitation = Invitation::with_registration_id(&node, registration_id);
        assert_eq!(
            publish(&node, invitation.bytes()),
            Response::PublishLinkingBundle,
            "registration_id = {registration_id:#06x}"
        );
        let fetched = fetched_bundle(&node, &invitation.temporary_id());
        assert_eq!(fetched.as_bytes(), invitation.bytes());
    }
}

#[test]
fn a_version_or_a_key_type_byte_the_format_does_not_know_is_invalid() {
    // C6 (ADR 0025 §2.6.1 step 3): version 0x01 only, type byte 0x05 on each
    // curve key, 0x0A (ML-KEM-1024) on the Kyber key. The edits break the
    // signature too, so INVALID proves the structure is checked first.
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    let bytes = invitation.bytes();
    let edits = [
        ("version 0x00", with_byte(bytes, VERSION_AT, 0x00)),
        ("version 0x02", with_byte(bytes, VERSION_AT, 0x02)),
        ("identity type 0x06", with_byte(bytes, IDENTITY_AT, 0x06)),
        ("device type 0x06", with_byte(bytes, DEVICE_AT, 0x06)),
        (
            "signed prekey type 0x06",
            with_byte(bytes, SIGNED_PREKEY_AT, 0x06),
        ),
        ("kyber type 0x07", with_byte(bytes, KYBER_PREKEY_AT, 0x07)),
    ];
    for (name, forged) in edits {
        assert_eq!(publish(&node, &forged), invalid(), "{name}");
    }
    assert_nothing_bound(&node, &invitation);
}

#[test]
fn a_linking_bundle_with_a_kyber1024_prekey_is_refused() {
    // ADR 0012 section 4 card PQ-15: the round-3 Kyber1024 type byte 0x08,
    // which libsignal still reads, is not the ML-KEM-1024 type 0x0A. The edit
    // breaks the signature too, so INVALID (not DENIED) proves the type byte is
    // refused by the structure step, and nothing is bound.
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    let bytes = invitation.bytes();
    assert_eq!(bytes[KYBER_PREKEY_AT], 0x0A);
    assert_eq!(
        publish(&node, &with_byte(bytes, KYBER_PREKEY_AT, 0x08)),
        invalid()
    );
    assert_nothing_bound(&node, &invitation);
}

#[test]
fn the_checks_run_in_the_order_of_the_adr_and_the_first_refusal_wins() {
    // ADR 0025 §2.6.1: "a request with several faults gets the first refusal
    // of this order". Each case has a fault at one step and another at a later
    // one; the earlier answer is the one that comes back.
    let node = IntroNode::new(&[]);
    let now = now_ms(&node);
    let stale = |created_at_ms: u64| Invitation::at(node.clock.as_ref(), created_at_ms);

    // Structure (step 3) before time (step 4).
    let late = stale(now + CREATED_AT_WINDOW_MS + 1);
    assert_eq!(
        publish(&node, &with_byte(late.bytes(), VERSION_AT, 0x02)),
        invalid()
    );
    // Time (step 4) before the requester (step 5).
    assert_eq!(
        publish_from(&node, None, late.bytes()),
        Response::TimestampRefused { node_time_ms: now }
    );
    // The requester (step 5) before key forms (step 7).
    let fresh = Invitation::now(&node);
    let bad_key = with_curve_point(fresh.bytes(), IDENTITY_AT, TORSION_POINT);
    assert_eq!(publish_from(&node, None, &bad_key), denied());
    // Key forms (step 7) before the caps (step 11).
    let lives: Vec<Invitation> = (0..2).map(|_| Invitation::now(&node)).collect();
    for live in &lives {
        assert_eq!(publish(&node, live.bytes()), Response::PublishLinkingBundle);
    }
    assert_eq!(publish(&node, &bad_key), invalid());
    // Other bytes for a live account (step 10) before the cap (step 11): the
    // prefix is full now, and a third bundle would be QUOTA_EXCEEDED, but this
    // request names an account the prefix holds, so the earlier refusal wins.
    let other_bytes = lives[0].resigned_at(now + 1);
    assert_ne!(&other_bytes, lives[0].bytes());
    assert_eq!(publish(&node, &other_bytes), denied());
    // The caps (step 11) before the signatures (step 12): A28 above.
    let other = Invitation::now(&node);
    let forged = splice(fresh.bytes(), other.bytes(), BUNDLE_SIGNATURE_AT);
    assert_eq!(publish(&node, &forged), quota());
}

#[test]
fn a_fetch_of_an_unknown_account_is_denied() {
    let node = IntroNode::new(&[]);
    assert_eq!(fetch(&node, &[0x42; 32]), denied());
}

#[test]
fn a_read_of_the_temporary_queue_needs_the_bound_device_key() {
    // The binding is made with the device key inside the verified bundle: its
    // proof reads, a proof of any other temporary identity does not (ADR 0025
    // §2.6.2).
    let node = IntroNode::new(&[]);
    let invitation = Invitation::now(&node);
    assert_eq!(
        publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(blobs_of(&read(&node, &invitation)), 0);
    let stranger = Invitation::now(&node);
    let reader = PeerId::random();
    let account_id = invitation.temporary_id();
    let nonce = read_challenge(&node, &reader, &account_id);
    let proof = stranger
        .temporary
        .sign_intro_read(&node.peer.to_bytes(), &nonce)
        .unwrap();
    assert_eq!(
        read_with(&node, &reader, &account_id, *proof.as_bytes(), nonce),
        denied()
    );
}
