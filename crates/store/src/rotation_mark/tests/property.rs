// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of `pigeon_core::rotation::rounds` over random sequences of joins, due calls and
//! completions at arbitrary times, forwards and backwards (a clock set back at will): the record
//! the rules leave always decodes to the same mark (`decode(encode(mark)) == mark`), and after a
//! set-back no round is due later than `now` plus the maximum of the setting.

use pigeon_core::rotation::rounds::{self, DueRound, RoundRead, RoundTime, RoundVerdict};
use pigeon_crypto::mothers::device_auth_public_key;
use proptest::prelude::*;

use super::{RotationMark, network};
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

fn is_empty(mark: &RotationMark) -> bool {
    mark.networks().next().is_none()
}

/// The mark as the store reads it: its encoding and the schedules that decode to.
fn read_of(mark: &RotationMark) -> RoundRead {
    if is_empty(mark) {
        return RoundRead::absent();
    }
    RoundRead::stored(mark.encode(), |bytes| {
        RotationMark::decode(bytes).map(RotationMark::into_schedules)
    })
    .unwrap()
}

/// What the store does with a verdict: the schedules of its subjects replace those of the mark.
fn apply(mark: &mut RotationMark, verdict: &RoundVerdict) {
    for (network, schedule) in verdict.next_schedules() {
        mark.put(network.clone(), schedule.clone());
    }
}

/// A mark with nothing is never stored, as the writer decides.
fn canonical(mark: &RotationMark) -> bool {
    is_empty(mark) || RotationMark::decode(&mark.encode()).as_ref() == Ok(mark)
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
        let public = network(b"public");
        let mut mark = RotationMark::default();
        let mut handed: Vec<DueRound> = Vec::new();
        for step in steps {
            match step {
                Step::Join { now, delay } => {
                    let joined = rounds::join(
                        &read_of(&mark),
                        &[device_auth_public_key()],
                        std::slice::from_ref(&public),
                        RoundTime {
                            now,
                            maximum: MAXIMUM,
                        },
                        |_| Ok::<_, StoreError>(now + delay),
                    )
                    .unwrap();
                    if let Some(verdict) = joined {
                        apply(&mut mark, &verdict);
                    }
                    for round in mark.mailbox(&public).unwrap().rounds() {
                        prop_assert!(round.written_at() <= now, "no round is written after now");
                    }
                }
                Step::Due { now } => {
                    let (verdict, rounds) = rounds::due(
                        &read_of(&mark),
                        std::slice::from_ref(&public),
                        RoundTime {
                            now,
                            maximum: MAXIMUM,
                        },
                    )
                    .unwrap();
                    if let Some(verdict) = verdict {
                        apply(&mut mark, &verdict);
                    }
                    handed = rounds;
                    let held = mark.mailbox(&public).map_or(&[][..], |schedule| schedule.rounds());
                    for round in held {
                        prop_assert!(
                            round.deadline() <= now + MAXIMUM,
                            "no deadline later than now + maximum after a set-back"
                        );
                    }
                }
                Step::Complete { index } => {
                    if index < handed.len()
                        && let Ok(verdict) = rounds::complete(&read_of(&mark), handed.remove(index))
                    {
                        apply(&mut mark, &verdict);
                    }
                }
            }
            prop_assert!(canonical(&mark), "decode(encode(mark)) == mark after {step:?}");
        }
    }
}
