// SPDX-License-Identifier: AGPL-3.0-only
//! When a refusal leaves on a connection that named a network (ADR 0038 section 2.3):
//! at a whole multiple of a fixed time after the request arrived, so its delay does not
//! tell a set with rows from an empty one. The end of the work shows in no answer, only
//! the step it falls in.

use std::time::Duration;

use tokio::time::Instant;

/// How long after its request a refusal leaves at the earliest, and the step of every
/// later moment.
pub const PRIVATE_REFUSAL_FLOOR: Duration = Duration::from_millis(50);

/// Whether an answer gives the requester what it asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answered {
    /// It does.
    Success,
    /// Every other answer.
    Refusal,
}

impl Answered {
    /// A success when `granted`.
    pub(crate) const fn when(granted: bool) -> Self {
        if granted {
            Self::Success
        } else {
            Self::Refusal
        }
    }
}

/// Which answers to a request wait for the floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Floor {
    /// All of them.
    Always,
    /// All but a success.
    UnlessSuccess,
}

impl Floor {
    /// The moment of `answer` to a request that arrived at `arrival` and whose work is
    /// done now; `None` for an answer that does not wait.
    pub(crate) fn leaves_at(self, arrival: Instant, answer: Answered) -> Option<Instant> {
        match (self, answer) {
            (Self::UnlessSuccess, Answered::Success) => None,
            (Self::UnlessSuccess, Answered::Refusal) | (Self::Always, _) => {
                Some(refusal_leaves_at(arrival))
            }
        }
    }
}

/// The moment of a refusal of a request that arrived at `arrival` and whose work is done
/// now: the first whole multiple of the floor after the arrival that has not passed.
pub(crate) fn refusal_leaves_at(arrival: Instant) -> Instant {
    let took = arrival.elapsed().as_nanos();
    let steps = took.div_ceil(PRIVATE_REFUSAL_FLOOR.as_nanos()).max(1);
    arrival + PRIVATE_REFUSAL_FLOOR * u32::try_from(steps).unwrap_or(u32::MAX)
}

#[cfg(test)]
pub(crate) mod tests {
    use tokio::time::advance;

    use super::*;

    const NANO: Duration = Duration::from_nanos(1);

    /// How long the work of a request took, and when after the arrival its refusal
    /// leaves.
    pub(crate) const STEPS: [(Duration, Duration); 6] = [
        (Duration::ZERO, PRIVATE_REFUSAL_FLOOR),
        (
            PRIVATE_REFUSAL_FLOOR.saturating_sub(NANO),
            PRIVATE_REFUSAL_FLOOR,
        ),
        (PRIVATE_REFUSAL_FLOOR, PRIVATE_REFUSAL_FLOOR),
        (
            PRIVATE_REFUSAL_FLOOR.saturating_add(NANO),
            PRIVATE_REFUSAL_FLOOR.saturating_mul(2),
        ),
        (
            PRIVATE_REFUSAL_FLOOR.saturating_mul(2),
            PRIVATE_REFUSAL_FLOOR.saturating_mul(2),
        ),
        (
            PRIVATE_REFUSAL_FLOOR.saturating_mul(7).saturating_add(NANO),
            PRIVATE_REFUSAL_FLOOR.saturating_mul(8),
        ),
    ];

    #[tokio::test(start_paused = true)]
    async fn a_refusal_leaves_at_the_first_whole_multiple_after_its_work() {
        for (work, leaves_after) in STEPS {
            let arrival = Instant::now();
            advance(work).await;
            assert_eq!(
                refusal_leaves_at(arrival) - arrival,
                leaves_after,
                "{work:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_success_of_a_request_held_by_a_mailbox_key_does_not_wait() {
        let arrival = Instant::now();
        let floor = Some(arrival + PRIVATE_REFUSAL_FLOOR);
        for (rule, answer, leaves_at) in [
            (Floor::Always, Answered::Success, floor),
            (Floor::Always, Answered::Refusal, floor),
            (Floor::UnlessSuccess, Answered::Success, None),
            (Floor::UnlessSuccess, Answered::Refusal, floor),
        ] {
            assert_eq!(
                rule.leaves_at(arrival, answer),
                leaves_at,
                "{rule:?} {answer:?}"
            );
        }
    }
}
