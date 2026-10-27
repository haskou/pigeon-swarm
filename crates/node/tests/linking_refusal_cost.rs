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
//! publish, which also checks all three signatures and then stores. So three
//! publishes are timed through the real handler, each run from a fresh source
//! prefix so the rate never gets in the way:
//!
//! - step 7: a non-canonical identity key, refused at the first key form check
//!   (one `is_canonical` and what comes before it);
//! - step 12 on the first signature (one `XEdDSA` verification);
//! - an accepted publish (three verifications, then the commit): the ceiling of
//!   a refusal on the last signature.
//!
//! The numbers are printed (run with `--nocapture`) and recorded on the card.
//! The asserts keep the order the numbers must have, which a handler that
//! skipped a signature check or ran the check before the rate would break. The
//! token count is exact, not timed: five refusals from one prefix empty its
//! bucket, the sixth is `QUOTA_EXCEEDED`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use common::{
    intro_node::IntroNode,
    linking::{
        BUNDLE_SIGNATURE_AT, IDENTITY_AT, Invitation, KYBER_PREKEY_SIGNATURE_AT,
        NON_CANONICAL_POINT, NoStoredAccounts, linking_service, splice, with_curve_point,
    },
};
use pigeon_node::{
    connection_gate::SourcePrefix,
    linking::{LinkingLimits, LinkingService, PublishOutcome, PublishRate},
};
use pigeon_proto::mailbox_v1::LinkingBundleBytes;

/// Runs of each refusal: the median of this many is stable on a busy machine.
const RUNS: usize = 101;

fn service(node: &IntroNode) -> LinkingService {
    linking_service(
        node,
        Arc::new(NoStoredAccounts),
        LinkingLimits {
            publish_rate: PublishRate::default(),
            // Room for every accepted publish of the timing run.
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

/// One publish to time: the requests (one per run, each sent from its own
/// source prefix) and the answer every request must get.
struct Timed {
    requests: Vec<LinkingBundleBytes>,
    answer: PublishOutcome,
}

/// Median time of each case over its runs. The cases are interleaved, one
/// run of each in turn, so a slow moment of the machine reaches all of them.
fn interleaved_medians(service: &LinkingService, cases: &[Timed]) -> Vec<Duration> {
    let mut timings: Vec<Vec<Duration>> = vec![Vec::with_capacity(RUNS); cases.len()];
    for run in 0..RUNS {
        for (index, (case, timing)) in cases.iter().zip(&mut timings).enumerate() {
            // A prefix of its own for every request: the rate never answers.
            let prefix = SourcePrefix::V6(u128::try_from(index * RUNS + run).unwrap());
            let start = Instant::now();
            let outcome = service.publish(&case.requests[run], Some(prefix));
            timing.push(start.elapsed());
            assert_eq!(outcome, case.answer, "case {index}, run {run}");
        }
    }
    timings
        .into_iter()
        .map(|mut timing| {
            timing.sort();
            timing[RUNS / 2]
        })
        .collect()
}

#[test]
fn the_worst_refusal_at_step_12_costs_at_most_an_accepted_publish() {
    let node = IntroNode::new(&[]);
    let service = service(&node);
    let cases = [
        Timed {
            requests: (0..RUNS).map(|_| at_key_forms(&node)).collect(),
            answer: PublishOutcome::Invalid,
        },
        Timed {
            requests: (0..RUNS)
                .map(|_| forged_at(&node, BUNDLE_SIGNATURE_AT))
                .collect(),
            answer: PublishOutcome::Denied,
        },
        Timed {
            requests: (0..RUNS).map(|_| accepted(&node)).collect(),
            answer: PublishOutcome::Applied,
        },
    ];
    let medians = interleaved_medians(&service, &cases);
    let (key_form, one_verify, accepted) = (medians[0], medians[1], medians[2]);
    // Both include the same key form checks; the second adds two verifications
    // and the commit, so the difference over two is a ceiling of one verification.
    let per_verify = accepted.saturating_sub(one_verify) / 2;
    println!("step 7, non-canonical identity key        median {key_form:?}");
    println!("step 12, first signature (1 verify)       median {one_verify:?}");
    println!("accepted (3 verifies + commit), ceiling   median {accepted:?}");
    println!("one verification, at most                 about {per_verify:?}");
    println!(
        "worst refusal / first-signature refusal <= {:.2}",
        accepted.as_secs_f64() / one_verify.as_secs_f64(),
    );

    assert!(
        one_verify > key_form,
        "a refusal at step 12 costs more than one at step 7"
    );
    assert!(
        accepted > one_verify,
        "an accepted publish checks two more signatures than a first-signature refusal"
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
