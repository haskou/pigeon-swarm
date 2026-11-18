// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of one mailbox over random sequences of joins, due calls and
//! completions at arbitrary times, forwards and backwards (a clock set back at
//! will): the record the rules leave always decodes to the same schedule
//! (`decode(encode(mark)) == mark`), and after a set-back no round is due later
//! than `now` plus the maximum of the setting.

use proptest::prelude::*;

use super::{MailboxSchedule, RotationMark, key, network};
use crate::error::StoreError;

/// The most the setting lets a rotation wait: 48 hours, in whole seconds.
const MAXIMUM: u64 = 172_800;
/// The times the steps draw from: a few clusters so set-backs below written
/// times, ties and deadlines both happen often.
const TIMES: u64 = 400_000;

#[derive(Debug, Clone, Copy)]
enum Step {
    /// A revocation learned at `now`; the draw answers `delay` after `now`.
    Join { now: u64, delay: u64 },
    /// The due call at `now`.
    Due { now: u64 },
    /// The completion of the `index`-th round the last due call returned.
    Complete { index: usize },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        (0..TIMES, 1..=MAXIMUM).prop_map(|(now, delay)| Step::Join { now, delay }),
        (0..TIMES).prop_map(|now| Step::Due { now }),
        (0usize..4).prop_map(|index| Step::Complete { index }),
    ]
}

fn canonical(mailbox: &MailboxSchedule) -> bool {
    let mark = RotationMark {
        mailboxes: [(network(b"public"), mailbox.clone())]
            .into_iter()
            .collect(),
    };
    // A mailbox with nothing is never stored, as the writer decides.
    mailbox.key_count() == 0 || RotationMark::decode(&mark.encode()).as_ref() == Ok(&mark)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn every_sequence_of_joins_dues_and_completions_leaves_a_record_that_decodes(
        steps in proptest::collection::vec(step(), 1..24),
    ) {
        let mut mailbox = MailboxSchedule::default();
        let mut handed = Vec::new();
        for step in steps {
            match step {
                Step::Join { now, delay } => {
                    mailbox
                        .join(vec![key()], (now, MAXIMUM), || Ok::<_, StoreError>(now + delay))
                        .unwrap();
                    for round in &mailbox.rounds {
                        prop_assert!(round.written_at <= now, "no round is written after now");
                    }
                }
                Step::Due { now } => {
                    mailbox.clamp(now, MAXIMUM);
                    handed = mailbox.seal_due(now);
                    for round in &mailbox.rounds {
                        prop_assert!(
                            round.deadline <= now + MAXIMUM,
                            "no deadline later than now + maximum after a set-back"
                        );
                    }
                }
                Step::Complete { index } => {
                    if let Some(keys) = handed.get(index) {
                        let _ = mailbox.complete(keys);
                    }
                }
            }
            prop_assert!(canonical(&mailbox), "decode(encode(mark)) == mark after {step:?}");
        }
    }
}
