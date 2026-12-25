// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notices through the owned handle (ADR 0027 section 2.5; ADR 0028 section 2.9): the
//! pending notices grouped by change, the answer to one change and the wake that tells a front end
//! to list them again.
//!
//! The stored notices are the truth. The list reads them from the profile file alone, asks no node
//! and works on a removed device. The wake carries no payload: it says "the notices changed", and
//! a front end that misses one finds the change at its next list. An answer is local: it moves one
//! change out of pending and signs, revokes and sends nothing.

use std::{collections::BTreeMap, future::Future};

use tokio::sync::watch;

use super::{Handle, HandleError, command::Command, local_read::LocalRead, wire::Slot};
use crate::{ChangeId, NoticeAnswer, StoredNotice};

/// The name of one change of the own device list, as a front end gives it back with an answer. The
/// owner thread alone makes it, and it carries the number of that thread (as a `ReceiverId` does),
/// so the id of a change that one handle listed is no change of another handle: a front end that
/// kept a list of a closed account cannot answer a change of the next account, which counts its
/// changes from 1 again. It has no constructor from numbers. Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnDeviceChangeId {
    owner: u64,
    change: ChangeId,
}

impl OwnDeviceChangeId {
    /// The id of `change` in the owner thread `owner`.
    pub(super) const fn of(owner: u64, change: ChangeId) -> Self {
        Self { owner, change }
    }

    /// The change this id names in the owner thread `owner`, or `None` for the id of another
    /// owner thread. The one comparison of the owner, made before any store read.
    pub(super) const fn change_in(self, owner: u64) -> Option<ChangeId> {
        if self.owner == owner {
            Some(self.change)
        } else {
            None
        }
    }
}

/// The notices one change raised, which the user answers as a whole. Public data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnDeviceChange {
    id: OwnDeviceChangeId,
    notices: Vec<StoredNotice>,
}

impl OwnDeviceChange {
    /// The id that [`Handle::answer_own_device_change`] takes.
    #[must_use]
    pub const fn id(&self) -> OwnDeviceChangeId {
        self.id
    }

    /// Every notice of the change, in ascending notice id order. The notices of a change are not
    /// next to each other in the stored order, which is why the handle groups them.
    #[must_use]
    pub fn notices(&self) -> &[StoredNotice] {
        &self.notices
    }

    /// The pending `notices` grouped by change, in ascending change id order, under the ids of the
    /// owner thread `owner`. The one rule of the grouping: a front end that grouped the notices
    /// itself could answer a change it did not show.
    pub(super) fn group(owner: u64, notices: Vec<StoredNotice>) -> Vec<Self> {
        let mut changes: BTreeMap<ChangeId, Vec<StoredNotice>> = BTreeMap::new();
        for notice in notices {
            changes.entry(notice.change_id()).or_default().push(notice);
        }
        changes
            .into_iter()
            .map(|(change, notices)| Self {
                id: OwnDeviceChangeId::of(owner, change),
                notices,
            })
            .collect()
    }
}

/// Tells a front end that the own-device notices changed: list them again. Made by
/// [`Handle::own_device_notice_wake`].
///
/// A wake holds no payload, and several commits before a read are one wake. It never keeps the
/// owner thread alive: it ends when that thread does.
#[derive(Debug)]
pub struct OwnDeviceNoticeWake {
    receiver: watch::Receiver<()>,
}

impl OwnDeviceNoticeWake {
    /// Waits for the next change of the notices. A new wake is ready at once, so a front end that
    /// takes the wake, lists the notices and then waits misses nothing in between. `None` once
    /// the owner thread ended and the last change was given.
    pub async fn next(&mut self) -> Option<()> {
        self.receiver.changed().await.ok()
    }
}

impl Handle {
    /// The pending own-device notices grouped by change, in ascending change order, read from the
    /// profile file with no network request and no node dialled. A device that was removed lists
    /// them too. The list is a full read of the stored notices, at most 3 199 (ADR 0027 section
    /// 2.4); it waits for no command that waits for a node.
    ///
    /// # Errors
    /// The future gives [`HandleError::Sdk`] with `OwnRecordInvalid` for a stored record that does
    /// not decode: never an empty list.
    pub fn own_device_notices(
        &self,
    ) -> impl Future<Output = Result<Vec<OwnDeviceChange>, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::OwnDeviceNotices { reply })
    }

    /// Answers the change `change` names, every notice of it, as `answer` says: "this was me"
    /// ([`NoticeAnswer::Mine`]) or "this was not me" ([`NoticeAnswer::NotMine`]). Both only store
    /// the answer: neither signs, revokes, rotates, sends nor dials, and revoking a device stays a
    /// separate operation that needs the user's authorization.
    ///
    /// # Errors
    /// The future gives [`HandleError::OwnDeviceAnswer`] with `UnknownChange` for a change that is
    /// not listed, one that a newer list replaced and one of another handle (nothing is read for
    /// that), and `AlreadyAnswered` for a change that has its answer (the first answer stands). A
    /// notices record that does not decode, or a store that fails, is [`HandleError::Sdk`] and
    /// nothing was written.
    pub fn answer_own_device_change(
        &self,
        change: OwnDeviceChangeId,
        answer: NoticeAnswer,
    ) -> impl Future<Output = Result<(), HandleError>> + Send + use<> {
        self.call(|reply| Command::AnswerOwnDeviceChange {
            change: Slot::new(change),
            answer: Slot::new(answer),
            reply,
        })
    }

    /// A wake that is ready at once and then fires after every commit that raised notices (a
    /// removal seen while the handle is open included, also when the notices cannot be read back)
    /// and after every answer. The caller lists the notices after each wake.
    ///
    /// The wake is no clock: a change reaches it when the re-check or another fetch commits it. The
    /// first check of a network runs when the re-check starts, the later ones 15 to 45 minutes apart
    /// (ADR 0027 section 10). The commit and the wake come beside a long receive or a `link_send`,
    /// and the list is a read of the profile, which waits for no node.
    #[must_use]
    pub fn own_device_notice_wake(&self) -> OwnDeviceNoticeWake {
        let mut receiver = self.wake.clone();
        receiver.mark_changed();
        OwnDeviceNoticeWake { receiver }
    }
}
