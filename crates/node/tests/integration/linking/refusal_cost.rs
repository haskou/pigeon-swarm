// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of a refused publish (ADR 0025 section 2.6.1): what the worst refusal at
//! step 12 costs, and that every refusal costs the requester exactly one token.
//!
//! A requester without the identity key can only fail at the first signature, and a
//! test cannot build a refusal on the last one (the signing key never leaves
//! `pigeon-crypto`); its cost is bounded by that of an accepted publish. The cost is
//! proved by operation counts from `pigeon_crypto::work_count`, not by time. Three
//! publishes go through the real handler, each from a fresh source prefix, with
//! exact pinned counts: a non-canonical identity key (step 7, no signature check),
//! a refusal on the first signature (one verification) and an accepted publish
//! (three verifications, then the commit). A refusal never does more signature
//! checks than an accepted publish. Five refusals from one prefix empty its bucket
//! and the sixth is `QUOTA_EXCEEDED`. The commit is a database write and is not
//! counted.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::sync::Arc;

use common::{
    intro_node::IntroNode,
    linking::{
        BUNDLE_SIGNATURE_AT, IDENTITY_AT, Invitation, KYBER_PREKEY_SIGNATURE_AT,
        NON_CANONICAL_POINT, NoStoredAccounts, linking_service, splice, with_curve_point,
    },
};
use pigeon_crypto::work_count::{self, WorkCounts};
use pigeon_node::{
    connection_gate::{SourceKeys, SourcePrefix},
    linking::{LinkingLimits, LinkingService, PublishOutcome, PublishRate},
};
use pigeon_proto::mailbox_v1::LinkingBundleBytes;

/// The work of a publish refused at step 7: the key form check refuses the
/// identity key after its canonical key check, so no signature is checked and
/// nothing is hashed.
const AT_KEY_FORMS_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 0,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 1,
    hashed_bytes: 0,
};
/// The work of a publish refused at step 12 on the first signature: the three
/// key form checks of the bundle, the 53 bytes of `LinkingTemporaryId::of` (53 = 20
/// prefix `pigeon.account-id.v1` + 33 serialized identity key, ADR 0001 prefix
/// table), and one signature check. `publish` never hashes the linking
/// fingerprint.
const AT_FIRST_SIGNATURE_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 1,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 3,
    hashed_bytes: 53,
};
/// The work of an accepted publish: the work of the first-signature refusal,
/// two more signature checks, and the queue key twice, once for the earmark of
/// the reserve (`earmark_linking_queue`) and once for the binding
/// (`open_linking_queue`): 169 = 53 + 2 x 58, where 58 = 25 (prefix
/// `pigeon.intro-queue-key.v1`) + 32 (account id) + 1 (device id).
const ACCEPTED_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 3,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 3,
    hashed_bytes: 169,
};

fn service(node: &IntroNode) -> LinkingService {
    linking_service(
        node,
        Arc::new(NoStoredAccounts),
        LinkingLimits {
            publish_rate: PublishRate::default(),
            // Room for the accepted publish.
            linking_reserve_bytes: u64::MAX,
            max_tracked_prefixes: 4_096,
        },
    )
}

/// A real bundle refused at step 7.
fn at_key_forms(node: &IntroNode) -> LinkingBundleBytes {
    let invitation = Invitation::now(node);
    LinkingBundleBytes::new(with_curve_point(
        invitation.bytes(),
        IDENTITY_AT,
        NON_CANONICAL_POINT,
    ))
}

/// A real, valid bundle: accepted.
fn accepted(node: &IntroNode) -> LinkingBundleBytes {
    LinkingBundleBytes::new(*Invitation::now(node).bytes())
}

/// A real bundle whose signature at `offset` is the real signature of another
/// identity: `DENIED` at step 12, after the signatures checked before it passed.
fn forged_at(node: &IntroNode, offset: usize) -> LinkingBundleBytes {
    let victim = Invitation::now(node);
    let other = Invitation::now(node);
    LinkingBundleBytes::new(splice(victim.bytes(), other.bytes(), offset))
}

/// One publish to count: the request and the answer it must get.
struct Case {
    name: &'static str,
    request: LinkingBundleBytes,
    answer: PublishOutcome,
    work: WorkCounts,
}

/// Runs `work` and returns its result with the operations it did on this
/// thread. Earlier work (the fixtures sign and verify too) is dropped first.
fn counted<T>(work: impl FnOnce() -> T) -> (T, WorkCounts) {
    work_count::reset();
    let result = work();
    (result, work_count::take())
}

#[test]
fn the_worst_refusal_at_step_12_costs_at_most_an_accepted_publish() {
    let node = IntroNode::new(&[]);
    let service = service(&node);
    let cases = [
        Case {
            name: "step 7, non-canonical identity key",
            request: at_key_forms(&node),
            answer: PublishOutcome::Invalid,
            work: AT_KEY_FORMS_WORK,
        },
        Case {
            name: "step 12, first signature (1 verify)",
            request: forged_at(&node, BUNDLE_SIGNATURE_AT),
            answer: PublishOutcome::Denied,
            work: AT_FIRST_SIGNATURE_WORK,
        },
        Case {
            name: "accepted (3 verifies + commit), ceiling",
            request: accepted(&node),
            answer: PublishOutcome::Applied,
            work: ACCEPTED_WORK,
        },
    ];
    let mut measured = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        // A prefix of its own for every request: the rate never answers.
        let prefix = SourceKeys::single_level(SourcePrefix::V6(u128::try_from(index).unwrap()));
        let (outcome, work) = counted(|| service.publish(&case.request, Some(prefix)));
        assert_eq!(outcome, case.answer, "{}", case.name);
        assert_eq!(work, case.work, "{}", case.name);
        measured.push(work);
    }
    // The DoS bound as a comparison of counts: a refusal at step 12 checks more
    // than one at step 7, and an accepted publish checks more than a
    // first-signature refusal, so no refusal does more than an accepted one.
    let signature_checks: Vec<u32> = measured
        .iter()
        .map(|work| work.classical_signature_checks)
        .collect();
    assert!(
        signature_checks[0] < signature_checks[1] && signature_checks[1] < signature_checks[2],
        "signature checks per case: {signature_checks:?}"
    );
}

#[test]
fn every_refusal_at_step_12_spends_exactly_one_token() {
    let node = IntroNode::new(&[]);
    let service = service(&node);
    let prefix = Some(SourceKeys::single_level(SourcePrefix::V4(7)));
    for refusal in 1..=5 {
        let request = forged_at(&node, KYBER_PREKEY_SIGNATURE_AT);
        assert_eq!(
            service.publish(&request, prefix),
            PublishOutcome::Denied,
            "refusal {refusal}"
        );
    }
    // Five tokens were spent, one each; the sixth request is stopped at step 6.
    let request = forged_at(&node, KYBER_PREKEY_SIGNATURE_AT);
    assert_eq!(
        service.publish(&request, prefix),
        PublishOutcome::QuotaExceeded
    );
}
