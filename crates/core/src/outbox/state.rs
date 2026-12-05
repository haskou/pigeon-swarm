// SPDX-License-Identifier: AGPL-3.0-only
//! The delivery state table of a queued copy, pure: [`transition`] is the one
//! place that says which move a trigger makes from which state, and the store
//! enforces the same moves on its rows.
//!
//! A copy is born `Queued` by the seal that commits it; the only moves out of
//! `Queued` are one terminal state, once, or a retry that changes nothing. No
//! terminal state moves to another state and nothing returns to `Queued`: a
//! manual resend is a new copy with a new seal and a new id. `Sent` means a
//! node accepted the copy; no end-to-end acknowledgement is a state. A terminal
//! record leaves only by pruning. Every other pair of state and trigger is
//! refused. The functions that match a state or a trigger list every variant
//! (`wildcard_enum_match_arm` is denied on each), so a new one is a compile error
//! here and not a silent refusal.

/// Why a copy ended as [`DeliveryState::Failed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureReason {
    /// The copy reached its age limit (or its age could not be proven).
    Expired,
    /// The custodian an intro copy is bound to refused it for good.
    Unreachable,
    /// Replaced by the copy of the next route of the same send, which carries the message on
    /// with its own state; no node refused this one.
    Superseded,
}

/// Why a copy ended as [`DeliveryState::Dropped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// The key of the device was revoked.
    Revoked,
    /// The account was sealed.
    AccountSealed,
    /// The active holder of the id is another key, or there is none.
    DeviceNotActive,
    /// The account of the copy is no contact any more.
    ContactGone,
}

/// Where a copy is in its life. Absent from the table is "no copy".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    /// Sealed and stored, not yet taken by a node; the only state with a blob.
    Queued,
    /// A node accepted the copy.
    Sent,
    /// The copy will never be sent.
    Failed(FailureReason),
    /// The copy was removed before a node took it.
    Dropped(DropReason),
}

impl DeliveryState {
    /// Whether the state is final: the copy holds no blob and never moves.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn is_terminal(self) -> bool {
        match self {
            Self::Queued => false,
            Self::Sent | Self::Failed(_) | Self::Dropped(_) => true,
        }
    }
}

/// What happens to a copy; each variant is one row of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// The seal commits: the copy is queued with its session row.
    Sealed,
    /// A retryable outcome: nothing moves but the in-memory backoff.
    RetryableOutcome,
    /// A node accepted the copy.
    NodeAccepted,
    /// The age limit was reached.
    AgeLimit,
    /// The bound custodian of an intro copy refused it for good.
    CustodianRefused,
    /// The copy of the next route of the same message was stored, so this one ends.
    Superseded,
    /// The copy is removed for this reason: a revocation, a sealed account, a
    /// holder check that failed or a contact that is gone.
    Dropped(DropReason),
    /// The retention or the cap of terminal records removes the record.
    Pruned,
}

impl Trigger {
    /// The terminal state this trigger ends a queued copy in, or `None` for a
    /// trigger that does not end one. The one map from a trigger to a state.
    #[deny(clippy::wildcard_enum_match_arm)]
    const fn ends_in(self) -> Option<DeliveryState> {
        match self {
            Self::NodeAccepted => Some(DeliveryState::Sent),
            Self::AgeLimit => Some(DeliveryState::Failed(FailureReason::Expired)),
            Self::CustodianRefused => Some(DeliveryState::Failed(FailureReason::Unreachable)),
            Self::Superseded => Some(DeliveryState::Failed(FailureReason::Superseded)),
            Self::Dropped(reason) => Some(DeliveryState::Dropped(reason)),
            Self::Sealed | Self::RetryableOutcome | Self::Pruned => None,
        }
    }
}

/// The pair of state and trigger is not a row of the table. Carries no copy
/// data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the delivery state table has no such move")]
pub struct TransitionRefused {
    /// The state the trigger found; `None` when there was no copy.
    pub from: Option<DeliveryState>,
    /// The trigger that has no row for `from`.
    pub trigger: Trigger,
}

/// The state after `trigger` found a copy in `from` (`None`: no copy). `None`
/// back means the record is gone.
///
/// # Errors
/// [`TransitionRefused`] for every pair the table has no row for: a seal over
/// an existing copy, a trigger with no copy, a move out of a terminal state,
/// a prune of a queued copy.
#[deny(clippy::wildcard_enum_match_arm)]
pub const fn transition(
    from: Option<DeliveryState>,
    trigger: Trigger,
) -> Result<Option<DeliveryState>, TransitionRefused> {
    let moved = match from {
        None => match trigger {
            Trigger::Sealed => Some(Some(DeliveryState::Queued)),
            Trigger::RetryableOutcome
            | Trigger::NodeAccepted
            | Trigger::AgeLimit
            | Trigger::CustodianRefused
            | Trigger::Superseded
            | Trigger::Dropped(_)
            | Trigger::Pruned => None,
        },
        Some(DeliveryState::Queued) => match trigger {
            Trigger::RetryableOutcome => Some(Some(DeliveryState::Queued)),
            Trigger::NodeAccepted
            | Trigger::AgeLimit
            | Trigger::CustodianRefused
            | Trigger::Superseded
            | Trigger::Dropped(_) => match trigger.ends_in() {
                Some(terminal) => Some(Some(terminal)),
                None => None,
            },
            Trigger::Sealed | Trigger::Pruned => None,
        },
        Some(DeliveryState::Sent | DeliveryState::Failed(_) | DeliveryState::Dropped(_)) => {
            match trigger {
                Trigger::Pruned => Some(None),
                Trigger::Sealed
                | Trigger::RetryableOutcome
                | Trigger::NodeAccepted
                | Trigger::AgeLimit
                | Trigger::CustodianRefused
                | Trigger::Superseded
                | Trigger::Dropped(_) => None,
            }
        }
    };
    match moved {
        Some(next) => Ok(next),
        None => Err(TransitionRefused { from, trigger }),
    }
}

#[cfg(test)]
mod tests;
