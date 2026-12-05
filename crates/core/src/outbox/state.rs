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
//! refused.

/// Why a copy ended as [`DeliveryState::Failed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureReason {
    /// The copy reached its age limit (or its age could not be proven).
    Expired,
    /// The custodian an intro copy is bound to refused it for good.
    Unreachable,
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

impl DropReason {
    /// The trigger of the table that drops a copy for this reason.
    #[must_use]
    pub const fn trigger(self) -> Trigger {
        match self {
            Self::Revoked => Trigger::Revoked,
            Self::AccountSealed => Trigger::AccountSealed,
            Self::DeviceNotActive => Trigger::DeviceNotActive,
            Self::ContactGone => Trigger::ContactGone,
        }
    }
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
    /// A revocation of the key was learned.
    Revoked,
    /// The send-time holder check failed.
    DeviceNotActive,
    /// A seal was accepted.
    AccountSealed,
    /// The account has no stored contact.
    ContactGone,
    /// The retention or the cap of terminal records removes the record.
    Pruned,
}

impl Trigger {
    /// The terminal state this trigger ends a queued copy in, or `None` for a
    /// trigger that does not end one.
    const fn ends_in(self) -> Option<DeliveryState> {
        match self {
            Self::NodeAccepted => Some(DeliveryState::Sent),
            Self::AgeLimit => Some(DeliveryState::Failed(FailureReason::Expired)),
            Self::CustodianRefused => Some(DeliveryState::Failed(FailureReason::Unreachable)),
            Self::Revoked => Some(DeliveryState::Dropped(DropReason::Revoked)),
            Self::DeviceNotActive => Some(DeliveryState::Dropped(DropReason::DeviceNotActive)),
            Self::AccountSealed => Some(DeliveryState::Dropped(DropReason::AccountSealed)),
            Self::ContactGone => Some(DeliveryState::Dropped(DropReason::ContactGone)),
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
pub const fn transition(
    from: Option<DeliveryState>,
    trigger: Trigger,
) -> Result<Option<DeliveryState>, TransitionRefused> {
    let moved = match (from, trigger) {
        (None, Trigger::Sealed) => Some(Some(DeliveryState::Queued)),
        (Some(DeliveryState::Queued), Trigger::RetryableOutcome) => {
            Some(Some(DeliveryState::Queued))
        }
        (Some(DeliveryState::Queued), ending) => match ending.ends_in() {
            Some(terminal) => Some(Some(terminal)),
            None => None,
        },
        // A queued copy took every trigger above, so only a finished record
        // reaches this arm.
        (Some(_finished), Trigger::Pruned) => Some(None),
        _ => None,
    };
    match moved {
        Some(next) => Ok(next),
        None => Err(TransitionRefused { from, trigger }),
    }
}

#[cfg(test)]
mod tests;
