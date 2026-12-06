// SPDX-License-Identifier: AGPL-3.0-only
//! The delivery state table of a queued copy, pure: [`transition`] is the one
//! place that says which move a trigger makes from which state, and the store
//! enforces the same moves on its rows (ADR 0021 section 2.6.2).
//!
//! A copy is born `Queued` by the seal that commits it, as a control copy (an
//! acknowledgement or a grant-only answer, no message id) or a message copy (a
//! text and its id). A node that takes a control copy ends it as `Sent`; a node
//! that takes a message copy moves it to `AwaitingAck`, which only its
//! end-to-end acknowledgement ends, as `Acknowledged`, or the delete of its
//! contact, as `Dropped(ContactGone)`. No terminal state moves
//! and nothing returns to `Queued`; a terminal record leaves only by pruning,
//! and a copy awaiting its acknowledgement is never pruned. Every other pair of
//! state and trigger is refused. The functions that match a state or a trigger
//! list every variant (`wildcard_enum_match_arm` is denied on each, and each new
//! function here carries the same attribute), so a new variant is a compile
//! error here and not a silent refusal.

/// What a queued copy carries, which decides how a node's acceptance ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyKind {
    /// No message id: a delivery acknowledgement or a grant-only answer. It is
    /// never acknowledged, so a node's acceptance ends it.
    Control,
    /// A text and its message id: it waits for the acknowledgement of the
    /// receiver once a node took it.
    Message,
}

/// Which caps let a new copy into the queue (ADR 0021 section 2.6.2): those
/// of every copy, for a text also the awaiting caps, and for an
/// acknowledgement, which a received text makes due, the acknowledgement share
/// of the total cap instead of the whole of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// A text and its id.
    Message,
    /// A control copy the user's own action queues: a grant-only answer.
    Control,
    /// An acknowledgement-only control copy.
    Acknowledgement,
}

impl Admission {
    /// The kind of the copy this admission queues.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn kind(self) -> CopyKind {
        match self {
            Self::Message => CopyKind::Message,
            Self::Control | Self::Acknowledgement => CopyKind::Control,
        }
    }
}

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
    Queued(CopyKind),
    /// A node accepted a control copy: final.
    Sent,
    /// A node accepted a message copy, whose acknowledgement has not arrived.
    AwaitingAck,
    /// The receiver acknowledged the message copy: final.
    Acknowledged,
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
            Self::Queued(_) | Self::AwaitingAck => false,
            Self::Sent | Self::Acknowledged | Self::Failed(_) | Self::Dropped(_) => true,
        }
    }
}

/// What happens to a copy; each variant is one row of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// The seal commits: the copy of this kind is queued with its session row.
    Sealed(CopyKind),
    /// A retryable outcome: nothing moves but the in-memory backoff.
    RetryableOutcome,
    /// A node accepted the copy.
    NodeAccepted,
    /// The acknowledgement of the copy arrived on the session address it was
    /// queued for.
    Acknowledged,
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
    /// The terminal state this trigger ends a queued copy of either kind in,
    /// or `None` for a trigger whose move depends on the kind or that does not
    /// end a queued copy. The one map from such a trigger to a state; a range
    /// drop, which reads names only, asks it.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn ends_any_queued(self) -> Option<DeliveryState> {
        match self {
            Self::AgeLimit => Some(DeliveryState::Failed(FailureReason::Expired)),
            Self::CustodianRefused => Some(DeliveryState::Failed(FailureReason::Unreachable)),
            Self::Superseded => Some(DeliveryState::Failed(FailureReason::Superseded)),
            Self::Dropped(reason) => Some(DeliveryState::Dropped(reason)),
            Self::Sealed(_)
            | Self::RetryableOutcome
            | Self::NodeAccepted
            | Self::Acknowledged
            | Self::Pruned => None,
        }
    }
}

/// The state a node's acceptance moves a queued copy of `kind` to.
#[deny(clippy::wildcard_enum_match_arm)]
const fn taken_by_a_node(kind: CopyKind) -> DeliveryState {
    match kind {
        CopyKind::Control => DeliveryState::Sent,
        CopyKind::Message => DeliveryState::AwaitingAck,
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
/// an acknowledgement of a copy that does not await one, a prune of a queued
/// copy or of one awaiting its acknowledgement.
#[deny(clippy::wildcard_enum_match_arm)]
pub fn transition(
    from: Option<DeliveryState>,
    trigger: Trigger,
) -> Result<Option<DeliveryState>, TransitionRefused> {
    let moved = match from {
        None => match trigger {
            Trigger::Sealed(kind) => Some(Some(DeliveryState::Queued(kind))),
            Trigger::RetryableOutcome
            | Trigger::NodeAccepted
            | Trigger::Acknowledged
            | Trigger::AgeLimit
            | Trigger::CustodianRefused
            | Trigger::Superseded
            | Trigger::Dropped(_)
            | Trigger::Pruned => None,
        },
        Some(DeliveryState::Queued(kind)) => match trigger {
            Trigger::RetryableOutcome => Some(Some(DeliveryState::Queued(kind))),
            Trigger::NodeAccepted => Some(Some(taken_by_a_node(kind))),
            Trigger::AgeLimit
            | Trigger::CustodianRefused
            | Trigger::Superseded
            | Trigger::Dropped(_) => trigger.ends_any_queued().map(Some),
            Trigger::Sealed(_) | Trigger::Acknowledged | Trigger::Pruned => None,
        },
        Some(DeliveryState::AwaitingAck) => match trigger {
            Trigger::Acknowledged => Some(Some(DeliveryState::Acknowledged)),
            Trigger::Dropped(DropReason::ContactGone) => {
                Some(Some(DeliveryState::Dropped(DropReason::ContactGone)))
            }
            Trigger::Dropped(
                DropReason::Revoked | DropReason::AccountSealed | DropReason::DeviceNotActive,
            )
            | Trigger::Sealed(_)
            | Trigger::RetryableOutcome
            | Trigger::NodeAccepted
            | Trigger::AgeLimit
            | Trigger::CustodianRefused
            | Trigger::Superseded
            | Trigger::Pruned => None,
        },
        Some(
            DeliveryState::Sent
            | DeliveryState::Acknowledged
            | DeliveryState::Failed(_)
            | DeliveryState::Dropped(_),
        ) => match trigger {
            Trigger::Pruned => Some(None),
            Trigger::Sealed(_)
            | Trigger::RetryableOutcome
            | Trigger::NodeAccepted
            | Trigger::Acknowledged
            | Trigger::AgeLimit
            | Trigger::CustodianRefused
            | Trigger::Superseded
            | Trigger::Dropped(_) => None,
        },
    };
    match moved {
        Some(next) => Ok(next),
        None => Err(TransitionRefused { from, trigger }),
    }
}

#[cfg(test)]
mod tests;
