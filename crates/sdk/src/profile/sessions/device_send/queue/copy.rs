// SPDX-License-Identifier: AGPL-3.0-only
//! The copy a seal leaves in the queue: where it goes and how it relates to the copies of its
//! message (ADR 0021 section 2.6.2).

use std::sync::{Arc, OnceLock};

use pigeon_core::{
    history::{charge::MAX_SEND_DEVICES, row_id::RowId},
    outbox::{MessageId, state::Admission},
    time::seconds_of,
};
use pigeon_crypto::account::AccountId;
use pigeon_store::{
    error::{OutboxError, StoreError},
    outbox::{Route, StateBaseKey},
};

use crate::profile::HistoryWriteError;

/// Where a queued copy goes: the route the seal was made for.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum CopyRoute {
    /// A `Put` into the mailbox of a grant of the network `network` (its id
    /// bytes), sealed at the size of a put; it goes by the grant of that
    /// network only.
    Mailbox {
        /// The network id bytes.
        network: Vec<u8>,
    },
    /// An intro blob of a send in the network `network`, sealed with the bundle of the node
    /// `custodian` (its peer id) and offered to that node first, then to the other nodes of the
    /// target.
    Intro {
        /// The network id bytes.
        network: Vec<u8>,
        /// The node peer id of the custodian.
        custodian: Vec<u8>,
    },
}

impl CopyRoute {
    /// The id bytes of the network of the send.
    pub(in crate::profile::sessions::device_send) fn network(&self) -> &[u8] {
        match self {
            Self::Mailbox { network } | Self::Intro { network, .. } => network,
        }
    }

    /// The route as the store keeps it.
    pub(super) fn to_store(&self) -> Route {
        match self {
            Self::Mailbox { network } => Route::Mailbox {
                network: network.clone(),
            },
            Self::Intro { network, custodian } => Route::Intro {
                network: network.clone(),
                custodian: custodian.clone(),
            },
        }
    }
}

/// The history row of the text of one send, shared by every copy of that send: the first copy
/// that commits writes it in its own transaction and every later copy carries its index. Its
/// time is read once, so the row and every copy of the send are stamped alike and the message has
/// one age. It also holds the lasting id of the row, drawn once for the send, and the number of
/// devices the send reaches, which the pointer of the row is charged at.
///
/// The row of an unsent text (ADR 0021 section 2.6.2, "Unsent") has the id of that text, and the
/// transaction that writes the row ends the text.
pub(crate) struct SentRow {
    id: RowId,
    unsent: bool,
    time_ms: u64,
    index: OnceLock<u64>,
    devices: OnceLock<u8>,
}

impl SentRow {
    /// The row of a send made at `time_ms` (milliseconds since 1970), not written yet, under a
    /// new id.
    pub(crate) fn at(time_ms: u64) -> Arc<Self> {
        Self::new(RowId::fresh(), false, time_ms)
    }

    /// The row of the send of the unsent text `id` made at `time_ms`, not written yet: the time is
    /// the one of the send, not the one the text was stored at.
    pub(crate) fn of_unsent(id: RowId, time_ms: u64) -> Arc<Self> {
        Self::new(id, true, time_ms)
    }

    fn new(id: RowId, unsent: bool, time_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            id,
            unsent,
            time_ms,
            index: OnceLock::new(),
            devices: OnceLock::new(),
        })
    }

    /// The lasting id of the row. Local data: it is never sent, and no copy of the send carries
    /// it.
    pub(crate) const fn id(&self) -> &RowId {
        &self.id
    }

    /// The unsent text that the write of this row ends, or `None` for a text that was never
    /// stored as one.
    pub(crate) fn unsent(&self) -> Option<&RowId> {
        self.unsent.then_some(&self.id)
    }

    /// The time of the row, in milliseconds since 1970: the time every copy of the send carries
    /// in its payload.
    pub(crate) const fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// The time every copy of the send is queued at, in unix seconds.
    pub(super) const fn enqueued_at(&self) -> u64 {
        seconds_of(self.time_ms)
    }

    /// The index of the row once a committed copy wrote it.
    pub(super) fn index(&self) -> Option<u64> {
        self.index.get().copied()
    }

    /// Records the index a committed copy wrote the row at; a later call changes nothing.
    pub(super) fn written(&self, index: u64) {
        let _ = self.index.set(index);
    }

    /// Records how many devices the send reaches, 1 to 127; the first call wins and a later one
    /// changes nothing, so the size the pointer of the row is charged at is the one the send
    /// first knew.
    pub(crate) fn reaches(&self, devices: usize) {
        let most = usize::try_from(MAX_SEND_DEVICES).unwrap_or(1);
        let devices = u8::try_from(devices.clamp(1, most)).unwrap_or(1);
        let _ = self.devices.set(devices);
    }

    /// How many devices the send reaches: what [`SentRow::reaches`] recorded, one before that.
    pub(super) fn devices(&self) -> u8 {
        self.devices.get().copied().unwrap_or(1)
    }
}

/// How a queued copy relates to the copies of its message.
#[derive(Clone)]
pub(crate) enum CopyLine {
    /// A new copy: the first of a message or of its device, or a control copy (`None`, which has
    /// no text and no row).
    Fresh(Option<Arc<SentRow>>),
    /// The copy of the next route of a copy still queued: it takes the id, attempt, history index
    /// and queue time of the copy it replaces, in the transaction that deletes that copy.
    Reroute,
    /// The one new seal of a text a node took and nothing acknowledged, read from its history
    /// row at `history_index`; its queue time is the time of that row.
    Reseal {
        /// The index of the history row that holds the text.
        history_index: u64,
        /// The time of that row, in milliseconds since 1970.
        sent_ms: u64,
        /// The session state of the first seal, on which nothing answered: the new seal never
        /// goes on it. `None` for a copy that is still queued, which waited for no answer.
        silent: Option<StateBaseKey>,
    },
    /// The one seal of a text kept as a pending row until its keys arrived: the copy takes the id,
    /// the history index and the enqueue time of that row, in the transaction that deletes it.
    Kept {
        /// The index of the history row that holds the text.
        history_index: u64,
        /// The enqueue time of the pending row, in unix seconds.
        enqueued_at: u64,
    },
}

/// The copy a seal leaves in the queue: its identity, where it goes and how it relates to its
/// message. Made by the route, which decides the seal (a `Put` at the size of a put, an intro
/// blob at the size of an intro, per custodian).
#[derive(Clone)]
pub(crate) struct QueueCopy {
    pub(crate) id: MessageId,
    pub(crate) route: CopyRoute,
    pub(super) line: CopyLine,
    /// The owed entry of the seen message ids (sender account, message id) that
    /// the commit of this copy settles: the copy is the acknowledgement it owed.
    pub(super) settles: Option<(AccountId, MessageId)>,
}

impl QueueCopy {
    /// A control copy with a fresh id for `route` (ADR 0013 row 35).
    pub(crate) fn fresh(route: CopyRoute) -> Self {
        Self {
            id: MessageId::fresh(),
            route,
            line: CopyLine::Fresh(None),
            settles: None,
        }
    }

    /// A copy of the text whose history row is `row`, with a fresh id for `route`.
    pub(crate) fn of_text(route: CopyRoute, row: Arc<SentRow>) -> Self {
        Self {
            id: MessageId::fresh(),
            route,
            line: CopyLine::Fresh(Some(row)),
            settles: None,
        }
    }

    /// The copy of `route` that replaces the queued copy `id` of the route before it.
    pub(crate) const fn rerouted(id: MessageId, route: CopyRoute) -> Self {
        Self {
            id,
            route,
            line: CopyLine::Reroute,
            settles: None,
        }
    }

    /// The new seal of the copy `id`, whose text is row `history_index` of the history, written
    /// at `sent_ms`, and whose first seal nothing answered on the session state `silent`.
    pub(crate) const fn resealed(
        id: MessageId,
        route: CopyRoute,
        history_index: u64,
        sent_ms: u64,
        silent: Option<StateBaseKey>,
    ) -> Self {
        Self {
            id,
            route,
            line: CopyLine::Reseal {
                history_index,
                sent_ms,
                silent,
            },
            settles: None,
        }
    }

    /// The copy of the text kept as the pending row `id`, whose text is row `history_index` of the
    /// history, written at `enqueued_at` (unix seconds).
    pub(crate) const fn kept(
        id: MessageId,
        route: CopyRoute,
        history_index: u64,
        enqueued_at: u64,
    ) -> Self {
        Self {
            id,
            route,
            line: CopyLine::Kept {
                history_index,
                enqueued_at,
            },
            settles: None,
        }
    }

    /// This copy settles the owed entry (`sender`, `id`) of the seen message ids in
    /// the transaction that queues it.
    pub(crate) const fn settling(mut self, sender: AccountId, id: MessageId) -> Self {
        self.settles = Some((sender, id));
        self
    }

    /// The commit of this copy wrote the history row of its send at `index`: the copies of the
    /// send that follow carry it.
    pub(in crate::profile) fn row_written(&self, index: u64) {
        if let CopyLine::Fresh(Some(row)) = &self.line {
            row.written(index);
        }
    }

    /// Whether the copy is the seal of a text kept as a pending row.
    pub(in crate::profile::sessions::device_send) const fn is_kept(&self) -> bool {
        matches!(self.line, CopyLine::Kept { .. })
    }

    /// The session state on which nothing answered the first seal of this copy: this seal must not
    /// go on it. `None` for a copy that is no new seal of such a text, the copy of a next route
    /// ([`CopyLine::Reroute`]) included: its message has its new state already.
    pub(in crate::profile::sessions::device_send) const fn silent_state(
        &self,
    ) -> Option<StateBaseKey> {
        match &self.line {
            CopyLine::Reseal { silent, .. } => *silent,
            CopyLine::Fresh(_) | CopyLine::Reroute | CopyLine::Kept { .. } => None,
        }
    }

    /// The time the copy is queued at, in unix seconds, when `now` is the time of the seal.
    pub(super) fn queued_at(&self, now: u64) -> u64 {
        match &self.line {
            CopyLine::Fresh(Some(row)) => row.enqueued_at(),
            CopyLine::Reseal { sent_ms, .. } => seconds_of(*sent_ms),
            CopyLine::Kept { enqueued_at, .. } => *enqueued_at,
            CopyLine::Fresh(None) | CopyLine::Reroute => now,
        }
    }
}

/// What a commit stores for a copy besides its blob: the caps it is admitted under and, for a
/// new copy of a text, the text its history row holds.
#[derive(Clone, Copy)]
pub(in crate::profile) struct Entry<'a> {
    pub(in crate::profile) admission: Admission,
    pub(in crate::profile) text: Option<&'a [u8]>,
}

/// Why a copy was not queued: the write of its history row failed, the unsent text it was to end
/// is gone, or any other store error. Each rolls the transaction back; the first two are the error
/// of the whole send.
#[derive(Clone, Copy)]
pub(in crate::profile) enum EnqueueError {
    /// The history row of the text could not be written.
    HistoryRow(StoreError),
    /// The unsent text of the send was deleted or replaced since the send read it: nothing of it
    /// may leave. The history is sound.
    UnsentNotThere,
    /// Any other store error: a cap, a transition the table refuses, the backend.
    Store(StoreError),
}

impl From<StoreError> for EnqueueError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl EnqueueError {
    /// The store error, whichever it was.
    pub(in crate::profile) const fn into_store(self) -> StoreError {
        match self {
            Self::HistoryRow(error) | Self::Store(error) => error,
            Self::UnsentNotThere => StoreError::Outbox(OutboxError::UnsentNotThere),
        }
    }

    /// Why the history row could not be written, when that is what failed.
    pub(in crate::profile) fn history(self) -> Option<HistoryWriteError> {
        match self {
            Self::HistoryRow(error) => Some(error.into()),
            Self::UnsentNotThere | Self::Store(_) => None,
        }
    }
}
