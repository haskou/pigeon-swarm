// SPDX-License-Identifier: AGPL-3.0-only
//! Case A4 of the linking publish (ADR 0025 §2.3, §2.6.1 steps 8 and 12, PS-619,
//! review finding SL-R610 F1): the bundle signature covers
//! `pigeon.linking-bundle.v1 || temporary id || bytes`, and the node derives
//! the temporary id from the identity key (spec section 3.13.7). A bundle whose
//! signer put another id `X` in that message, with
//! `X != SHA-256("pigeon.account-id.v1" || identity key)`, must be denied and
//! bind neither the derived id nor `X`.
//!
//! The bundles are the frozen negative vectors of
//! `crates/crypto/tests/vectors/linking_bundle_v1.txt` (the `a4_*` entries),
//! mirrored byte for byte in `tests/vectors/linking_a4.txt` because the
//! `source-scope` guard forbids an include from another crate (the oracle
//! checks that the two files agree): real `XEdDSA` signatures of one identity key over the wrong account, made
//! once with libsignal and checked by `linking_bundle_oracle.py` (RFC 8032
//! verification in plain integers: the signature holds for `X`, not for the
//! derived account). `TemporaryIdentity` has no arbitrary-message signer in its
//! public API, so these exact bytes cannot be built at test time; they are
//! frozen instead. No stub verifier, no hand-made signature.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::collections::BTreeMap;

use common::{
    intro_node::{IntroNode, denied},
    linking::{
        BUNDLE_SIGNATURE_AT, IDENTITY_AT, Invitation, fetch, fetched_bundle, now_ms, publish, put,
        reserve,
    },
    records::{Account, Device},
};
use pigeon_crypto::identity_records::linking_bundle::{
    bundle::LinkingBundle, temporary_id::LinkingTemporaryId,
};
use pigeon_proto::mailbox_v1::{Response, limits::LINKING_BUNDLE_BYTES};

const VECTORS: &str = include_str!("../vectors/linking_a4.txt");

/// One `name=hex` entry of the frozen vector file.
fn entry(name: &str) -> Vec<u8> {
    static_vectors()
        .get(name)
        .unwrap_or_else(|| panic!("the vector {name} exists"))
        .clone()
}

fn static_vectors() -> BTreeMap<String, Vec<u8>> {
    VECTORS
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let (name, hex) = line.split_once('=').expect("name=hex");
            (name.to_owned(), from_hex(hex))
        })
        .collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "an even number of hex digits");
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn array<const N: usize>(name: &str) -> [u8; N] {
    entry(name).try_into().expect("the vector has this length")
}

fn bundle(name: &str) -> [u8; LINKING_BUNDLE_BYTES] {
    array(name)
}

/// `created_at_ms` of the A4 vectors. It equals the start time of the
/// `IntroNode` clock (`ManualClock::at_unix_secs(1_800_000_000)` in
/// `common/intro_node.rs`), so the honest control is inside the `created_at`
/// window of ADR 0025 §2.6.1 step 4. If that clock changes, the vectors must be
/// regenerated; `the_honest_control_...` asserts the coupling.
const VECTOR_CREATED_AT_MS: u64 = 1_800_000_000_000;

/// The refused publish held no prefix slot (ADR 0025 §2.6.1 step 11): the same
/// prefix still publishes its two live bundles, the honest control and a fresh
/// invitation. A node that counted the refused bundle would answer the second
/// with `QUOTA_EXCEEDED`.
fn assert_prefix_slot_is_free(node: &IntroNode) {
    assert_eq!(
        publish(node, &bundle("a4_honest_bundle")),
        Response::PublishLinkingBundle,
        "the honest control"
    );
    let fresh = Invitation::now(node);
    assert_eq!(
        publish(node, fresh.bytes()),
        Response::PublishLinkingBundle,
        "a fresh invitation from the same prefix"
    );
}

/// After a refused publish the account is bound to nothing: no bundle is
/// fetched and no queue takes a reservation or a blob (ADR 0021 §2.7).
fn assert_unbound(node: &IntroNode, account_id: &[u8; 32], which: &str) {
    assert_eq!(fetch(node, account_id), denied(), "fetch of {which}");
    assert_eq!(reserve(node, account_id), denied(), "reserve of {which}");
    assert_eq!(put(node, account_id), denied(), "put of {which}");
}

#[test]
fn the_frozen_victim_id_is_the_temporary_id_of_the_canonical_test_key_not_its_account() {
    // The vector names its victim by the classical-only hash of the canonical
    // test key (spec section 3.13.7): the temporary id that key would have,
    // never the `AccountId` of the stored test account, which also hashes its
    // ML-DSA-87 key.
    let alice = Account::alice();
    let victim = array::<32>("a4_victim_account_id");
    assert_eq!(
        &victim,
        LinkingTemporaryId::of(alice.keys().identity_public_key()).as_bytes()
    );
    assert_ne!(victim, alice.id());
}

#[test]
fn the_a4_bundles_derive_the_frozen_account_with_the_real_key_checks() {
    // Self-check of the mirror with the real crypto: every bundle names the
    // frozen identity key and hashes to the frozen derived account.
    for name in [
        "a4_honest_bundle",
        "a4_victim_bundle",
        "a4_no_domain_bundle",
    ] {
        let canonical = LinkingBundle::parse(&entry(name))
            .expect("parses")
            .check_keys()
            .expect("canonical keys");
        assert_eq!(
            canonical.temporary_id().as_bytes(),
            &array::<32>("a4_derived_account_id"),
            "{name}"
        );
    }
}

#[test]
fn the_a4_bundles_differ_from_the_honest_control_only_in_the_bundle_signature() {
    let honest = bundle("a4_honest_bundle");
    for name in ["a4_victim_bundle", "a4_no_domain_bundle"] {
        let forged = bundle(name);
        assert_eq!(forged[..BUNDLE_SIGNATURE_AT], honest[..BUNDLE_SIGNATURE_AT]);
        assert_ne!(forged[BUNDLE_SIGNATURE_AT..], honest[BUNDLE_SIGNATURE_AT..]);
    }
    assert_eq!(
        honest[IDENTITY_AT..IDENTITY_AT + 33],
        entry("a4_identity_public_key")
    );
}

/// The bundle is signed for the temporary id of a stored account's key: the
/// node derives its own id from the bundle's key and never reads the signed
/// one, so it binds neither id, nor the stored account.
#[test]
fn a_bundle_signed_for_the_temporary_id_of_a_stored_accounts_key_is_denied_and_binds_nothing() {
    let node = IntroNode::new(&[]);
    let (alice, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&alice, &device);
    let derived = array::<32>("a4_derived_account_id");
    let victim = array::<32>("a4_victim_account_id");

    assert_eq!(publish(&node, &bundle("a4_victim_bundle")), denied());

    assert_unbound(&node, &derived, "the derived id");
    // No temporary bundle was bound to the victim id or the account either.
    assert_eq!(fetch(&node, &victim), denied(), "fetch of the victim id");
    assert_eq!(fetch(&node, &alice.id()), denied(), "fetch of the account");
    assert_prefix_slot_is_free(&node);
}

#[test]
fn the_custodian_queue_of_the_victim_stays_its_own_after_the_a4_publish() {
    let node = IntroNode::new(&[]);
    let (alice, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&alice, &device);
    let victim = alice.id();
    assert_eq!(publish(&node, &bundle("a4_victim_bundle")), denied());

    // A read of the victim queue with a proof of another device key is denied.
    let reader = libp2p::PeerId::random();
    let nonce = common::linking::read_challenge(&node, &reader, &victim);
    let stranger = Device::new(1);
    let proof = alice.intro_read_proof(&stranger, 1, &node.peer, &nonce);
    assert_eq!(
        common::linking::read_with(&node, &reader, &victim, proof, nonce),
        denied()
    );
    // The custodian key reads it.
    let nonce = common::linking::read_challenge(&node, &reader, &victim);
    let proof = alice.intro_read_proof(&device, 1, &node.peer, &nonce);
    let read = common::linking::read_with(&node, &reader, &victim, proof, nonce);
    assert_eq!(common::linking::blobs_of(&read), 0);
}

#[test]
fn a_bundle_signed_for_the_hash_without_the_domain_is_denied_and_binds_neither_account() {
    let node = IntroNode::new(&[]);
    let derived = array::<32>("a4_derived_account_id");
    let no_domain = array::<32>("a4_no_domain_account_id");
    assert_ne!(derived, no_domain);

    assert_eq!(publish(&node, &bundle("a4_no_domain_bundle")), denied());

    assert_unbound(&node, &derived, "the derived account");
    assert_unbound(&node, &no_domain, "the hash without the domain");
    assert_prefix_slot_is_free(&node);
}

#[test]
fn the_honest_control_of_the_same_identity_is_accepted_and_binds_only_the_derived_account() {
    // Control: the setup is sound (time window, prefix, key forms), so the
    // refusals above come from the bundle signature over the wrong account.
    let node = IntroNode::new(&[]);
    assert_eq!(
        now_ms(&node),
        VECTOR_CREATED_AT_MS,
        "the clock the vectors assume"
    );
    let derived = array::<32>("a4_derived_account_id");
    let honest = bundle("a4_honest_bundle");
    assert_eq!(publish(&node, &honest), Response::PublishLinkingBundle);
    assert_eq!(fetched_bundle(&node, &derived).as_bytes(), &honest);
    assert_unbound(
        &node,
        &array::<32>("a4_no_domain_account_id"),
        "the hash without the domain",
    );
}
