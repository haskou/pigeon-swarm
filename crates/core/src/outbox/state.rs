// SPDX-License-Identifier: AGPL-3.0-only
//! The delivery state table of a queued copy, pure: [`transition`] is the one
//! place that says which move a trigger makes from which state, and the store
//! enforces the same moves on its rows (ADR 0021 section 2.6.2).
//!
//! A copy is born `Queued` by the seal that commits it, as a control copy or a
//! message copy (a text and its id, in its first or its one re-sealed round). A
//! text that cannot be sealed yet is born `Pending` instead: it holds no blob,
//! only the place of its text in the history, and becomes the `Queued` first
//! round of the same id when its keys arrive, or ends as `Failed(Expired)` or
//! `Dropped` without ever being sent.
//! A node that takes a control copy ends it as `Sent`; a node that takes a
//! message copy moves it to `AwaitingAck` of its round, which the
//! acknowledgement ends as `Acknowledged`, or the delete of its contact as
//! `Dropped(ContactGone)`. When this device is removed from its account, or the
//! use of the network of the copy ends on this device, a text copy a node took
//! ends as `Sent` too, and a copy no node is known to have taken ends as
//! `Dropped`. The first round that nothing answers goes back to
//! `Queued` once, as the re-sealed round, which ends as `Failed`. No terminal
//! state moves and a copy awaiting its acknowledgement is never pruned. Every
//! other pair of state and trigger is refused. Each `match` on a state or a
//! trigger lists its variants (`wildcard_enum_match_arm` is denied on it).

/// Which seal of a text a message copy is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Round {
    /// The first seal of the text.
    First,
    /// The one new seal of the text, made after no acknowledgement answered the
    /// first one.
    Reseal,
}

/// What a queued copy carries, which decides how a node's acceptance ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyKind {
    /// No message id: a delivery acknowledgement or a grant-only answer. It is
    /// never acknowledged, so a node's acceptance ends it.
    Control,
    /// A text and its message id, in its `Round`: it waits for the
    /// acknowledgement of the receiver once a node took it.
    Message(Round),
}

/// Which caps let a new copy into the queue (ADR 0021 section 2.6.2): those
/// of every copy, for a new text also the awaiting caps, and for an
/// acknowledgement, which a received text makes due, the acknowledgement share
/// of the total cap instead of the whole of it. A copy that carries a message
/// on (its re-seal, or its copy on the next route) takes the queued caps only:
/// the message already holds its awaiting room or its queue place. A text copy
/// sealed from its pending row takes the awaiting caps only: the pending row
/// held its queue place since it was kept, so the move adds no count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// A text and its id.
    Message,
    /// A control copy the user's own action queues: a grant-only answer.
    Control,
    /// An acknowledgement-only control copy.
    Acknowledgement,
    /// A message copy that continues a message already in the outbox.
    Continuation,
    /// A text copy sealed from its pending row, under the id of that row.
    Kept,
}

impl Admission {
    /// Whether a new copy of `kind` may be queued under this admission: a text
    /// in its first round as [`Admission::Message`], a control copy as
    /// [`Admission::Control`], and an acknowledgement, which is a control copy,
    /// as [`Admission::Acknowledgement`]. A continuation never makes a new
    /// copy: it writes the copy that replaces one already in the outbox.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn admits_new_copy(self, kind: CopyKind) -> bool {
        match (self, kind) {
            (Self::Message | Self::Kept, CopyKind::Message(Round::First))
            | (Self::Control | Self::Acknowledgement, CopyKind::Control) => true,
            (Self::Message | Self::Kept, CopyKind::Control | CopyKind::Message(Round::Reseal))
            | (Self::Control | Self::Acknowledgement, CopyKind::Message(_))
            | (Self::Continuation, CopyKind::Control | CopyKind::Message(_)) => false,
        }
    }
}

/// Why a copy ended as [`DeliveryState::Failed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureReason {
    /// The copy reached its age limit (or its age could not be proven).
    Expired,
    /// Every node of the target refused the intro copy for good, or nothing could take a control
    /// copy: no intro node had a ticket or room for it while a grant is held, or its own grant is
    /// withheld or was refused.
    Unreachable,
    /// The re-sealed copy, or the first one when there was no room to re-seal
    /// it, got no acknowledgement and the sender holds a write grant of the
    /// receiving account: it may be lost, and the user may send it again.
    Unacknowledged,
    /// As [`FailureReason::Unacknowledged`], and the sender holds no write
    /// grant of the receiving account: the request was not answered yet.
    Unanswered,
}

/// The two reasons a copy that was taken by a node fails when no
/// acknowledgement answers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unconfirmed {
    /// The receiving account accepted the sender at some point.
    Unacknowledged,
    /// The receiving account gave the sender no write grant.
    Unanswered,
}

impl Unconfirmed {
    /// The reason of a copy no acknowledgement answered: [`Unconfirmed::Unacknowledged`] when the
    /// sender holds a write grant of any device of the receiving account (a device grants only
    /// an accepted correspondent), else [`Unconfirmed::Unanswered`]. Unanswered never hides a
    /// possible loss: the grant is the only proof that the account accepted.
    #[must_use]
    pub const fn of_grant(sender_holds_a_grant: bool) -> Self {
        if sender_holds_a_grant {
            Self::Unacknowledged
        } else {
            Self::Unanswered
        }
    }

    /// The failure this reason ends a copy in.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn reason(self) -> FailureReason {
        match self {
            Self::Unacknowledged => FailureReason::Unacknowledged,
            Self::Unanswered => FailureReason::Unanswered,
        }
    }
}

/// Why a copy ended as [`DeliveryState::Dropped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// The key of the device the copy was for was revoked.
    Revoked,
    /// The account was sealed.
    AccountSealed,
    /// The active holder of the id is another key, or there is none.
    DeviceNotActive,
    /// The account of the copy is no contact any more.
    ContactGone,
    /// The history row that holds the text of the copy is gone: nothing is left to send.
    HistoryGone,
    /// This device was removed from its account before the text was sealed: no node ever had it.
    OwnDeviceRemovedUnsent,
    /// This device was removed from its account while the copy was queued: no node said that it
    /// took the copy, and one may have.
    OwnDeviceRemovedQueued,
    /// The use of the network of the text ended on this device before the text was sealed: no node
    /// ever had it.
    NetworkEndedUnsent,
    /// The use of the network of the copy ended on this device while the copy was queued: no node
    /// said that it took the copy, and one may have.
    NetworkEndedQueued,
}

/// Where a copy is in its life. Absent from the table is "no copy".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    /// A text kept under local protection because it could not be sealed yet: no blob, no
    /// ratchet step; it is sealed once its keys arrive.
    Pending,
    /// Sealed and stored, not yet taken by a node; the only state with a blob.
    Queued(CopyKind),
    /// A node accepted a control copy, or had accepted a message copy when this device was removed
    /// from its account or the use of its network ended on this device: final.
    Sent,
    /// A node accepted a message copy of this round, whose acknowledgement has
    /// not arrived.
    AwaitingAck(Round),
    /// The receiver acknowledged the message copy: final.
    Acknowledged,
    /// The copy will never be sent.
    Failed(FailureReason),
    /// The copy was removed, whether or not a node had taken it: a queued copy and a copy
    /// awaiting its acknowledgement are both dropped (ADR 0021 section 2.6.2).
    Dropped(DropReason),
}

impl DeliveryState {
    /// Whether the state is final: the copy holds no blob and never moves.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn is_terminal(self) -> bool {
        match self {
            Self::Pending | Self::Queued(_) | Self::AwaitingAck(_) => false,
            Self::Sent | Self::Acknowledged | Self::Failed(_) | Self::Dropped(_) => true,
        }
    }
}

/// What happens to a copy; each variant is one row of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// A text that cannot be sealed yet is kept as a pending row.
    Kept,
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
    /// Every node of the target refused an intro copy for good, or nothing can take a control
    /// copy: no intro node had a ticket or room for it while a grant is held, or its own grant is
    /// withheld or was refused.
    CustodianRefused,
    /// The wait before a re-seal passed with no acknowledgement of the first
    /// round: the copy is queued again, as the re-sealed round.
    ResealDue,
    /// No acknowledgement answered the copy and nothing is left to try: the
    /// wait after the re-sealed round passed, or the re-seal found no room.
    Unconfirmed(Unconfirmed),
    /// The copy of the next route of the same message replaced this one in the
    /// queue, under the same id; it is the same copy on another route.
    Rerouted,
    /// The copy is removed for this reason: a revocation, a sealed account, a
    /// holder check that failed, a contact that is gone or a text that is gone.
    Dropped(DropReason),
    /// This device was removed from its account: nothing can be sent from it any more, and each
    /// copy ends as what this device knows of it.
    OwnDeviceRemoved,
    /// The use of the network of the copy ended on this device: the copy is not sent there any
    /// more, and it ends as what this device knows of it.
    NetworkEnded,
    /// The retention or the cap of terminal records removes the record.
    Pruned,
}

impl Trigger {
    /// The terminal state this trigger ends a queued copy of either kind in,
    /// or `None` for a trigger whose move depends on the kind or that does not
    /// end a queued copy (a control copy holds no text, so it is never
    /// `HistoryGone`), and for a reason no drop may carry. The one map from
    /// such a trigger to a state; a range drop by reason asks it.
    #[must_use]
    #[deny(clippy::wildcard_enum_match_arm)]
    pub const fn ends_any_queued(self) -> Option<DeliveryState> {
        match self {
            Self::AgeLimit => Some(DeliveryState::Failed(FailureReason::Expired)),
            Self::CustodianRefused => Some(DeliveryState::Failed(FailureReason::Unreachable)),
            Self::Dropped(DropReason::HistoryGone)
            | Self::Kept
            | Self::Sealed(_)
            | Self::RetryableOutcome
            | Self::NodeAccepted
            | Self::Acknowledged
            | Self::ResealDue
            | Self::Unconfirmed(_)
            | Self::Rerouted
            | Self::OwnDeviceRemoved
            | Self::NetworkEnded
            | Self::Pruned => None,
            Self::Dropped(reason) => dropped_for(reason),
        }
    }
}

/// The state a drop for `reason` ends a copy in, or `None` for the reasons that no drop may
/// carry: only [`Trigger::OwnDeviceRemoved`] and [`Trigger::NetworkEnded`] write them.
#[deny(clippy::wildcard_enum_match_arm)]
const fn dropped_for(reason: DropReason) -> Option<DeliveryState> {
    match reason {
        DropReason::Revoked
        | DropReason::AccountSealed
        | DropReason::DeviceNotActive
        | DropReason::ContactGone
        | DropReason::HistoryGone => Some(DeliveryState::Dropped(reason)),
        DropReason::OwnDeviceRemovedUnsent
        | DropReason::OwnDeviceRemovedQueued
        | DropReason::NetworkEndedUnsent
        | DropReason::NetworkEndedQueued => None,
    }
}

/// The state a node's acceptance moves a queued copy of `kind` to.
#[deny(clippy::wildcard_enum_match_arm)]
const fn taken_by_a_node(kind: CopyKind) -> DeliveryState {
    match kind {
        CopyKind::Control => DeliveryState::Sent,
        CopyKind::Message(round) => DeliveryState::AwaitingAck(round),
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
/// an acknowledgement of a copy that no node took in any round, a second re-seal, a
/// prune of a queued copy or of one awaiting its acknowledgement.
#[deny(clippy::wildcard_enum_match_arm)]
pub fn transition(
    from: Option<DeliveryState>,
    trigger: Trigger,
) -> Result<Option<DeliveryState>, TransitionRefused> {
    let moved = match from {
        None => from_no_copy(trigger).map(Some),
        Some(DeliveryState::Pending) => from_pending(trigger).map(Some),
        Some(DeliveryState::Queued(kind)) => from_queued(kind, trigger).map(Some),
        Some(DeliveryState::AwaitingAck(round)) => from_awaiting(round, trigger).map(Some),
        Some(
            DeliveryState::Sent
            | DeliveryState::Acknowledged
            | DeliveryState::Failed(_)
            | DeliveryState::Dropped(_),
        ) => prunes_a_finished_copy(trigger).then_some(None),
    };
    moved.ok_or(TransitionRefused { from, trigger })
}

/// The state of a copy that does not exist yet after `trigger`: only the seal and the keep make
/// one.
#[deny(clippy::wildcard_enum_match_arm)]
const fn from_no_copy(trigger: Trigger) -> Option<DeliveryState> {
    match trigger {
        Trigger::Kept => Some(DeliveryState::Pending),
        Trigger::Sealed(kind) => match kind {
            // The re-sealed round is born only from the first round that awaits its
            // acknowledgement (`ResealDue`), never from a new seal.
            CopyKind::Message(Round::Reseal) => None,
            CopyKind::Control | CopyKind::Message(Round::First) => {
                Some(DeliveryState::Queued(kind))
            }
        },
        Trigger::RetryableOutcome
        | Trigger::NodeAccepted
        | Trigger::Acknowledged
        | Trigger::AgeLimit
        | Trigger::CustodianRefused
        | Trigger::ResealDue
        | Trigger::Unconfirmed(_)
        | Trigger::Rerouted
        | Trigger::OwnDeviceRemoved
        | Trigger::NetworkEnded
        | Trigger::Dropped(_)
        | Trigger::Pruned => None,
    }
}

/// The state of a queued copy of `kind` after `trigger`.
#[deny(clippy::wildcard_enum_match_arm)]
const fn from_queued(kind: CopyKind, trigger: Trigger) -> Option<DeliveryState> {
    match trigger {
        Trigger::RetryableOutcome | Trigger::Rerouted => Some(DeliveryState::Queued(kind)),
        Trigger::NodeAccepted => Some(taken_by_a_node(kind)),
        Trigger::Dropped(DropReason::HistoryGone) => match kind {
            CopyKind::Message(_) => Some(DeliveryState::Dropped(DropReason::HistoryGone)),
            CopyKind::Control => None,
        },
        // A node took the first copy of a text of the re-sealed round, so its acknowledgement can
        // arrive while the second one waits to go out.
        Trigger::Acknowledged => match kind {
            CopyKind::Message(Round::Reseal) => Some(DeliveryState::Acknowledged),
            CopyKind::Control | CopyKind::Message(Round::First) => None,
        },
        Trigger::OwnDeviceRemoved => {
            Some(ended_while_queued(kind, DropReason::OwnDeviceRemovedQueued))
        }
        Trigger::NetworkEnded => Some(ended_while_queued(kind, DropReason::NetworkEndedQueued)),
        Trigger::AgeLimit | Trigger::CustodianRefused | Trigger::Dropped(_) => {
            trigger.ends_any_queued()
        }
        Trigger::Kept
        | Trigger::Sealed(_)
        | Trigger::ResealDue
        | Trigger::Unconfirmed(_)
        | Trigger::Pruned => None,
    }
}

/// What a queued copy of `kind` ends as when nothing more is sent of it: a node took the first copy
/// of a text of the re-sealed round, and none said so of the others, which end for `reason`.
#[deny(clippy::wildcard_enum_match_arm)]
const fn ended_while_queued(kind: CopyKind, reason: DropReason) -> DeliveryState {
    match kind {
        CopyKind::Message(Round::Reseal) => DeliveryState::Sent,
        CopyKind::Control | CopyKind::Message(Round::First) => DeliveryState::Dropped(reason),
    }
}

/// The state of a pending text after `trigger`: its seal queues the first round of the same
/// message, its age limit fails it, and any drop, the removal of this device and the end of the use of
/// its network end it; it never reaches a node as it is.
#[deny(clippy::wildcard_enum_match_arm)]
const fn from_pending(trigger: Trigger) -> Option<DeliveryState> {
    match trigger {
        Trigger::Sealed(CopyKind::Message(Round::First)) => {
            Some(DeliveryState::Queued(CopyKind::Message(Round::First)))
        }
        Trigger::RetryableOutcome => Some(DeliveryState::Pending),
        Trigger::AgeLimit => Some(DeliveryState::Failed(FailureReason::Expired)),
        Trigger::Dropped(reason) => dropped_for(reason),
        Trigger::OwnDeviceRemoved => {
            Some(DeliveryState::Dropped(DropReason::OwnDeviceRemovedUnsent))
        }
        Trigger::NetworkEnded => Some(DeliveryState::Dropped(DropReason::NetworkEndedUnsent)),
        Trigger::Kept
        | Trigger::Sealed(CopyKind::Control | CopyKind::Message(Round::Reseal))
        | Trigger::NodeAccepted
        | Trigger::Acknowledged
        | Trigger::CustodianRefused
        | Trigger::ResealDue
        | Trigger::Unconfirmed(_)
        | Trigger::Rerouted
        | Trigger::Pruned => None,
    }
}

/// The state of a copy of `round` that a node took and that awaits its acknowledgement, after
/// `trigger`.
#[deny(clippy::wildcard_enum_match_arm)]
const fn from_awaiting(round: Round, trigger: Trigger) -> Option<DeliveryState> {
    match trigger {
        Trigger::Acknowledged => Some(DeliveryState::Acknowledged),
        Trigger::Unconfirmed(unconfirmed) => Some(DeliveryState::Failed(unconfirmed.reason())),
        Trigger::Dropped(reason) => dropped_for(reason),
        // A node took it, and no acknowledgement is waited for any more.
        Trigger::OwnDeviceRemoved | Trigger::NetworkEnded => Some(DeliveryState::Sent),
        Trigger::ResealDue => match round {
            Round::First => Some(DeliveryState::Queued(CopyKind::Message(Round::Reseal))),
            Round::Reseal => None,
        },
        Trigger::AgeLimit => match round {
            Round::First => Some(DeliveryState::Failed(FailureReason::Expired)),
            Round::Reseal => None,
        },
        Trigger::Kept
        | Trigger::Sealed(_)
        | Trigger::RetryableOutcome
        | Trigger::NodeAccepted
        | Trigger::CustodianRefused
        | Trigger::Rerouted
        | Trigger::Pruned => None,
    }
}

/// Whether `trigger` removes the record of a finished copy: only the prune does.
#[deny(clippy::wildcard_enum_match_arm)]
const fn prunes_a_finished_copy(trigger: Trigger) -> bool {
    match trigger {
        Trigger::Pruned => true,
        Trigger::Kept
        | Trigger::Sealed(_)
        | Trigger::RetryableOutcome
        | Trigger::NodeAccepted
        | Trigger::Acknowledged
        | Trigger::AgeLimit
        | Trigger::CustodianRefused
        | Trigger::ResealDue
        | Trigger::Unconfirmed(_)
        | Trigger::Rerouted
        | Trigger::OwnDeviceRemoved
        | Trigger::NetworkEnded
        | Trigger::Dropped(_) => false,
    }
}

#[cfg(test)]
mod tests;
