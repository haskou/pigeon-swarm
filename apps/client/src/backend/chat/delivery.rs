// SPDX-License-Identifier: AGPL-3.0-only
//! Where the own messages are: the one rule that turns the copies of a message
//! into the state the app shows, and the messages the runtime follows.
//!
//! - The state is folded from what the library answers for the lasting id of a
//!   message, and from nothing else: not from the report of its send, and not
//!   from its place in the history.
//! - A device of the contact with no copy counts as a lost copy, so a message
//!   is "sent" only when a node took it for every device.
//! - The keys of the contact say which copies that wait are paused, so each read
//!   of the states reads the trust in the contact too.
//! - A copy whose finished record is gone proves nothing: beside a taken one it
//!   makes the state not known, never "sent".
//! - A message is [`Delivery::NotDelivered`] only when no node can have had a copy
//!   ([`never_left`]). A copy that ended in another way may have arrived (ADR 0021
//!   section 2.6.2), so the message is unconfirmed.
//! - A message is followed while a copy of it can still change. The runtime
//!   holds its key and its state, no text. The outbox of the library takes a
//!   limited number of copies that wait, to go out or to be confirmed, which
//!   bounds the set.
//! - No node is asked here.

use std::collections::BTreeMap;

use pigeon_sdk::handle::MAX_HISTORY_PAGE_SIZE;
use pigeon_sdk::{
    CopyOfRow, DeliveryState, DeviceDelivery, DroppedReason, FailedReason, Handle, HandleError,
    HistoryRowId, RowDelivery,
};

use super::account::Account;
use super::session::{Shared, SharedState};
use super::trust::trust_now;
use crate::port::chat::{
    AccountKey, ChatEvent, ContactLine, Delivery, EndedWhy, Rest, RowKey, Told, Trust,
};

/// Whether the copy was dropped because its device is no longer one of the
/// contact.
const fn left_out(copy: CopyOfRow) -> bool {
    matches!(
        copy,
        CopyOfRow::State(DeliveryState::Dropped(
            DroppedReason::DeviceNotActive | DroppedReason::Revoked
        ))
    )
}

/// Whether the library holds the copy back until the number of the contact is
/// compared. Changed keys hold a text that is not sealed yet; a sealed copy
/// they hold only when the contact was verified.
const fn is_held(copy: CopyOfRow, trust: Trust) -> bool {
    match trust {
        Trust::NotVerified | Trust::Verified => false,
        Trust::KeysChangedNotVerified => {
            matches!(copy, CopyOfRow::State(DeliveryState::Pending))
        }
        Trust::KeysChangedVerified => matches!(
            copy,
            CopyOfRow::State(DeliveryState::Pending | DeliveryState::Queued)
        ),
    }
}

/// Whether the record of the lost copy proves that no node ever had it. Every
/// other end can follow a copy that a node took, or a request to a node that got
/// no answer.
const fn never_left(copy: CopyOfRow) -> bool {
    matches!(
        copy,
        CopyOfRow::State(DeliveryState::Dropped(
            DroppedReason::OwnDeviceRemovedUnsent | DroppedReason::NetworkEndedUnsent
        ))
    )
}

/// What the lost copies of a message have in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    /// No copy is lost.
    None,
    /// Every lost copy has this reason; `None` is one the app does not word.
    One(Option<EndedWhy>),
    /// They have more than one.
    Many,
}

impl Reason {
    /// The reason of these copies and one more lost for `why`.
    fn and(self, why: Option<EndedWhy>) -> Self {
        match self {
            Self::None => Self::One(why),
            Self::One(held) if held == why => self,
            Self::One(_) | Self::Many => Self::Many,
        }
    }

    /// The reason to show.
    const fn shown(self) -> Option<EndedWhy> {
        match self {
            Self::One(why) => why,
            Self::None | Self::Many => None,
        }
    }
}

/// The state of a message that reaches `devices` devices of the contact, from
/// its copies and the `trust` in the contact.
///
/// A copy for a device that left the contact is left out while another copy
/// remains; it still counts as a copy that was made.
pub(super) fn fold(devices: usize, copies: &[CopyOfRow], trust: Trust) -> Delivery {
    if copies.is_empty() || copies.len() > devices {
        return Delivery::NotKnown;
    }
    let others = copies.iter().any(|copy| !left_out(*copy));
    let held = copies.iter().any(|copy| is_held(*copy, trust));
    let (mut waits, mut taken, mut unanswered, mut gone) = (false, false, false, false);
    let mut lost = Reason::None;
    // Whether a node can have had a copy, one that is left out below included.
    let may_have_left = copies.iter().any(|copy| !never_left(*copy));
    for copy in copies {
        if is_held(*copy, trust) || (others && left_out(*copy)) {
            continue;
        }
        let why = match copy {
            // Nobody can say of either whether a node had it.
            CopyOfRow::Gone
            | CopyOfRow::State(DeliveryState::Dropped(
                DroppedReason::OwnDeviceRemovedQueued | DroppedReason::NetworkEndedQueued,
            )) => {
                gone = true;
                continue;
            }
            CopyOfRow::State(DeliveryState::Pending | DeliveryState::Queued) => {
                waits = true;
                continue;
            }
            CopyOfRow::State(DeliveryState::Sent | DeliveryState::Acknowledged) => {
                taken = true;
                continue;
            }
            CopyOfRow::State(DeliveryState::Failed(FailedReason::Unanswered)) => {
                unanswered = true;
                continue;
            }
            CopyOfRow::State(DeliveryState::Failed(FailedReason::Expired)) => {
                Some(EndedWhy::Expired)
            }
            CopyOfRow::State(DeliveryState::Dropped(DroppedReason::AccountSealed)) => {
                Some(EndedWhy::AccountSealed)
            }
            CopyOfRow::State(DeliveryState::Dropped(DroppedReason::ContactGone)) => {
                Some(EndedWhy::ContactGone)
            }
            CopyOfRow::State(DeliveryState::Dropped(DroppedReason::HistoryGone)) => {
                Some(EndedWhy::HistoryGone)
            }
            // No words: the two failures and the last say no more than the line
            // itself, and the others would tell about the devices of the
            // contact.
            CopyOfRow::State(
                DeliveryState::Failed(FailedReason::Unreachable | FailedReason::Unacknowledged)
                | DeliveryState::Dropped(
                    DroppedReason::Revoked
                    | DroppedReason::DeviceNotActive
                    | DroppedReason::OwnDeviceRemovedUnsent
                    | DroppedReason::NetworkEndedUnsent,
                ),
            ) => None,
        };
        lost = lost.and(why);
    }
    if copies.len() < devices {
        lost = Reason::Many;
    }
    if held {
        return if waits || taken || unanswered {
            Delivery::Partly(Rest::Paused)
        } else {
            Delivery::Paused
        };
    }
    match (waits, taken, unanswered, lost != Reason::None, gone) {
        (true, false, false, _, _) => Delivery::Waiting,
        (true, _, _, _, _) => Delivery::Partly(Rest::Waiting),
        (false, false, false, true, false) if may_have_left => Delivery::Unconfirmed(lost.shown()),
        (false, false, false, true, false) => Delivery::NotDelivered,
        (false, _, _, true, _) => Delivery::Partly(Rest::Lost),
        (false, false, true, false, false) => Delivery::NoAnswer,
        (false, _, true, false, _) => Delivery::Partly(Rest::NoAnswer),
        (false, true, false, false, false) => Delivery::Sent,
        (false, _, false, false, _) => Delivery::NotKnown,
    }
}

/// Whether a copy in this state can still change: it waits for a node, or a
/// node took it and nobody confirmed it.
const fn is_open(copy: CopyOfRow) -> bool {
    matches!(
        copy,
        CopyOfRow::State(DeliveryState::Pending | DeliveryState::Queued | DeliveryState::Sent)
    )
}

/// What one read of a message came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Seen {
    /// It is in this state, which can still change when `open`.
    State {
        /// The state.
        state: Delivery,
        /// Whether a copy of it can still change.
        open: bool,
    },
    /// It could not be read now.
    Unread,
}

/// What the copies of a message say; `devices` and `trust` as in [`fold`].
fn seen(devices: usize, copies: &[CopyOfRow], trust: Trust) -> Seen {
    Seen::State {
        state: fold(devices, copies, trust),
        open: copies.iter().any(|copy| is_open(*copy)),
    }
}

/// An own message the runtime follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Followed {
    /// The contact.
    with: AccountKey,
    /// The state given out last.
    told: Told,
}

/// The own messages whose state can still change, by key. In memory only, and
/// no text among it.
#[derive(Debug, Default)]
pub(super) struct Follow {
    rows: BTreeMap<RowKey, Followed>,
}

impl Follow {
    /// Takes what a read of `row` to `with` came to: gives the state to tell,
    /// and whether it is news. `count` numbers each state given out.
    ///
    /// A state that stays the same keeps its number. A message that could not
    /// be read keeps the state held, or is told as [`Told::NOT_READ`] when none
    /// is, and is read again either way. One that cannot change any more is let
    /// go of.
    pub(super) fn take(
        &mut self,
        count: &mut u64,
        with: AccountKey,
        row: RowKey,
        seen: Seen,
    ) -> (Told, bool) {
        let held = self.rows.get(&row).copied();
        let Seen::State { state, open } = seen else {
            let unread = Followed {
                with,
                told: Told::NOT_READ,
            };
            return (self.rows.entry(row).or_insert(unread).told, false);
        };
        let same = |last: Told| last.number > 0 && last.state == state && last.open == open;
        let (told, news) = match held {
            Some(held) if same(held.told) => (held.told, false),
            _ => {
                *count = count.saturating_add(1);
                let told = Told {
                    state,
                    number: *count,
                    open,
                };
                (told, true)
            }
        };
        if open {
            self.rows.insert(row, Followed { with, told });
        } else {
            self.rows.remove(&row);
        }
        (told, news)
    }

    /// Whether a message to `with` is followed.
    pub(super) fn follows(&self, with: AccountKey) -> bool {
        self.rows.values().any(|held| held.with == with)
    }

    /// The state held of `row`.
    pub(super) fn held(&self, row: RowKey) -> Option<Told> {
        self.rows.get(&row).map(|held| held.told)
    }

    /// Every message followed, with its contact.
    pub(super) fn all(&self) -> Vec<(AccountKey, RowKey)> {
        self.rows
            .iter()
            .map(|(row, held)| (held.with, *row))
            .collect()
    }

    /// Lets go of every message to `with`.
    pub(super) fn forget(&mut self, with: AccountKey) {
        self.rows.retain(|_, held| held.with != with);
    }
}

impl<A: Account> Shared<A> {
    /// Takes what a read of `row` to `with` came to, as [`Follow::take`]. The
    /// count belongs to the runtime and not to the account, so it never starts
    /// again while the app runs. `None` when no account is held any more.
    fn take_seen(&mut self, with: AccountKey, row: RowKey, seen: Seen) -> Option<(Told, bool)> {
        let session = self.session.as_mut()?;
        Some(session.follow.take(&mut self.told_count, with, row, seen))
    }
}

/// What the library answered for one message, or `None` when it could not be
/// read.
type Answer = Option<RowDelivery>;

/// The copies of `answer`; none for a message the library does not know.
fn copies_of(answer: &RowDelivery) -> (usize, Vec<CopyOfRow>) {
    match answer {
        RowDelivery::Unknown => (0, Vec::new()),
        RowDelivery::Copies { devices, copies } => (
            usize::from(*devices),
            copies.iter().map(DeviceDelivery::copy).collect(),
        ),
    }
}

/// What `ask`, the call of the library, answers for `rows`, in the order asked,
/// in calls of at most the rows it takes. A call that fails leaves its rows
/// unread.
async fn answers<F>(
    rows: &[RowKey],
    mut ask: impl FnMut(Vec<HistoryRowId>) -> F,
) -> Vec<(RowKey, Answer)>
where
    F: Future<Output = Result<Vec<Result<RowDelivery, HandleError>>, HandleError>>,
{
    let mut all = Vec::with_capacity(rows.len());
    for part in rows.chunks(MAX_HISTORY_PAGE_SIZE) {
        let ids = part
            .iter()
            .map(|row| HistoryRowId::from_bytes(*row.bytes()))
            .collect();
        let mut read = ask(ids).await.unwrap_or_default().into_iter();
        all.extend(
            part.iter()
                .map(|row| (*row, read.next().and_then(Result::ok))),
        );
    }
    all
}

/// What the library answered for a message to a contact with this `trust` came
/// to. One that could not be read is unread, and so is one whose contact has a
/// trust that could not be read.
fn seen_of(answer: Option<&RowDelivery>, trust: Option<Trust>) -> Seen {
    let (Some(answer), Some(trust)) = (answer, trust) else {
        return Seen::Unread;
    };
    let (devices, copies) = copies_of(answer);
    seen(devices, &copies, trust)
}

/// The state of the newest message of the chat with `contact`, just read, an own
/// one the list of chats gave with the copies `answer`, and whether it can still
/// change with nobody following a message to the contact yet. One that could not
/// be read is not known.
pub(super) fn newest_state(
    shared: &SharedState,
    contact: &ContactLine,
    answer: Option<&RowDelivery>,
) -> (Delivery, bool) {
    match seen_of(answer, Some(contact.trust)) {
        Seen::State { state, open } => {
            let followed = shared
                .borrow()
                .session
                .as_ref()
                .is_some_and(|session| session.follow.follows(contact.account));
            (state, open && !followed)
        }
        Seen::Unread => (Delivery::NotKnown, false),
    }
}

/// Reads where `rows` are, each with its contact, and follows the ones that
/// can still change. The trust in each contact is read once, after the copies.
/// Gives the state of each and whether it is news.
async fn read_rows(
    shared: &SharedState,
    handle: &Handle,
    rows: &[(AccountKey, RowKey)],
) -> Vec<(AccountKey, RowKey, Told, bool)> {
    let keys: Vec<RowKey> = rows.iter().map(|(_, row)| *row).collect();
    let mut trusts: BTreeMap<AccountKey, Option<Trust>> = BTreeMap::new();
    let mut told = Vec::with_capacity(rows.len());
    for ((with, _), (row, answer)) in rows
        .iter()
        .zip(answers(&keys, |ids| handle.delivery_of_rows(ids)).await)
    {
        let trust = if let Some(trust) = trusts.get(with) {
            *trust
        } else {
            let trust = trust_now(shared, handle, *with).await;
            trusts.insert(*with, trust);
            trust
        };
        let seen = seen_of(answer.as_ref(), trust);
        if let Some((now, news)) = shared.borrow_mut().take_seen(*with, row, seen) {
            told.push((*with, row, now, news));
        }
    }
    told
}

/// Where the own messages `rows` to the contact `with` are now, read from the
/// profile.
pub(super) async fn states_of(
    shared: &SharedState,
    handle: &Handle,
    with: AccountKey,
    rows: &[RowKey],
) -> BTreeMap<RowKey, Told> {
    let rows: Vec<(AccountKey, RowKey)> = rows.iter().map(|row| (with, *row)).collect();
    read_rows(shared, handle, &rows)
        .await
        .into_iter()
        .map(|(_, row, told, _)| (row, told))
        .collect()
}

/// The port call `delivery`: the state held of each message followed, and a
/// new read of the others, which may have ended since their page was read.
pub(super) async fn delivery(
    shared: &SharedState,
    with: AccountKey,
    rows: Vec<RowKey>,
) -> Vec<(RowKey, Told)> {
    let (handle, mut told, others) = {
        let state = shared.borrow();
        let Some(session) = state.session.as_ref() else {
            return Vec::new();
        };
        let mut told = Vec::new();
        let mut others = Vec::new();
        for row in rows {
            match session.follow.held(row) {
                Some(held) => told.push((row, held)),
                None => others.push(row),
            }
        }
        (session.handle.clone(), told, others)
    };
    if !others.is_empty() {
        told.extend(states_of(shared, &handle, with, &others).await);
    }
    told
}

/// A step of the tick: every message followed is read again, and the UI hears
/// of each change. "Sent" is not the end: a message is read until each copy is
/// confirmed, failed or dropped.
pub(super) async fn follow_rows(shared: &SharedState, handle: &Handle) {
    let rows = shared
        .borrow()
        .session
        .as_ref()
        .map(|session| session.follow.all())
        .unwrap_or_default();
    for (with, row, told, news) in read_rows(shared, handle, &rows).await {
        if news {
            shared
                .borrow()
                .emit(ChatEvent::Delivery { with, row, told });
        }
    }
}

#[cfg(test)]
mod tests;
