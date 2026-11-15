// SPDX-License-Identifier: AGPL-3.0-only
//! The cost of a refused publish (card PS-616, SL-T610 case A38, ADR 0025
//! section 2.6.1): what the worst refusal at step 12 costs, and that every
//! refusal costs the requester exactly one token.
//!
//! The three signatures are checked in the order bundle signature, signed
//! prekey signature, kyber prekey signature, and the bundle signature covers the
//! other two. A requester without the identity key can therefore only fail at
//! the first check. A refusal on the *last* signature needs a bundle signed by
//! its own identity key around a bad kyber signature, and a test cannot make
//! one (the signing key never leaves `pigeon-crypto`, and this crate depends on
//! no cryptographic library). Its cost is bounded by that of an accepted
//! publish, which also checks all three signatures and then stores.
//!
//! Since PS-653 (user decision 2026-10-28) the cost is proved by operation
//! counts from `pigeon_crypto::work_count` (card PS-652), not by time. Three
//! publishes go through the real handler, each from a fresh source prefix so the
//! rate never gets in the way, and each has exactly the counts pinned below:
//!
//! - step 7: a non-canonical identity key, refused at the first key form check
//!   (no signature check at all);
//! - step 12 on the first signature (one `XEdDSA` verification);
//! - an accepted publish (three verifications, then the commit): the ceiling of
//!   a refusal on the last signature.
//!
//! The denial-of-service bound of the ADR is then a comparison of counts: the signature checks
//! of a refusal are never more than those of an accepted publish, and a refusal
//! at step 7 does fewer than one at step 12. A handler that skipped a signature
//! check, ran one twice, or ran the check before the rate changes a count. The
//! token count is exact too: five refusals from one prefix empty its bucket, the
//! sixth is `QUOTA_EXCEEDED`.
//!
//! What counts cannot show: the cost of one operation, or the commit. The
//! commit is a database write, not a counted operation; it is the part of the
//! accepted publish that only the ceiling argument above covers.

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
    connection_gate::SourcePrefix,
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
/// the reserve (`earmark_linking_queue`, PS-601) and once for the binding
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
        let prefix = SourcePrefix::V6(u128::try_from(index).unwrap());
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
    let prefix = Some(SourcePrefix::V4(7));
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
