// SPDX-License-Identifier: AGPL-3.0-only
//! The notices about the own devices, served by the account library.
//!
//! [`OwnNotices`] is held by both halves of the first-run backend. The worker
//! puts the open account in it right after the session starts. The half on the
//! thread of the UI reads, waits and answers through it, also after the account
//! went over to the chat runtime. The worker takes it out when it closes the
//! account; a session that the runtime closed or lost it closes at the latest
//! when it looks at the folder for the next unlock.
//!
//! No call here asks a node. The library runs one command at a time and answers
//! a read of the profile beside it: an answer of the person ends a quiet read of
//! the inbox ([`Commands`]), and the read that follows a change waits for no
//! node. A read of the list and an answer never overlap ([`Held::turn`]), so a
//! list that still holds a change was read before its answer was asked for, and
//! never reaches the screen after it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use pigeon_sdk::handle::{OwnDeviceChange, OwnDeviceChangeId, OwnDeviceNoticeWake};
use pigeon_sdk::{
    DeviceFingerprint, Handle, HandleError, NoticeAnswer, OwnDeviceNoticeKind, StoredNotice,
};
use tokio::sync::Mutex as TurnMutex;

use super::chat::{BUSY_PAUSE, Commands};
use super::standing::{self, Standing};
use crate::port::devices::DeviceFingerprintText;
use crate::port::notices::{
    AnswerFault, ChangePart, NotRead, OwnAnswer, OwnChange, OwnChangeId, OwnChangeKind, OwnChanges,
    ThisDevice,
};

/// The open account, as the notices need it.
#[derive(Clone)]
struct Held {
    /// The session. The account closes with the owner of the session, not with
    /// this clone.
    handle: Handle,
    /// Fires after every change of the list. It is taken before the first
    /// read, and its first wait ends at once, so no change is missed between.
    wake: Arc<TurnMutex<OwnDeviceNoticeWake>>,
    /// Held for a whole read of the list and for a whole answer.
    turn: Arc<TurnMutex<()>>,
}

/// The numbers that stand for the changes of the library outside the backend.
#[derive(Default)]
struct Numbers {
    /// The number given last. None is used twice.
    last: u64,
    /// The changes of the last list.
    known: BTreeMap<OwnDeviceChangeId, u64>,
}

impl Numbers {
    /// Gives a number to every change of `listed` and forgets every other.
    fn take(&mut self, listed: &[OwnDeviceChange]) {
        let before = std::mem::take(&mut self.known);
        for change in listed {
            let number = before.get(&change.id()).copied().unwrap_or_else(|| {
                self.last = self.last.saturating_add(1);
                self.last
            });
            self.known.insert(change.id(), number);
        }
    }

    /// The number of the change `id`, when the last list had it.
    fn of(&self, id: OwnDeviceChangeId) -> Option<OwnChangeId> {
        self.known.get(&id).copied().map(OwnChangeId::new)
    }

    /// The change `asked` stands for, when the last list had it.
    fn change(&self, asked: OwnChangeId) -> Option<OwnDeviceChangeId> {
        self.known
            .iter()
            .find(|(_, number)| OwnChangeId::new(**number) == asked)
            .map(|(id, _)| *id)
    }
}

/// The door to the notices of the open account.
#[derive(Clone, Default)]
pub(super) struct OwnNotices {
    held: Arc<Mutex<Option<Held>>>,
    numbers: Arc<Mutex<Numbers>>,
    /// The commands of the person that run now, shared with the chat runtime.
    pub(super) running: Commands,
}

/// The value behind `mutex`. No code that holds the lock can panic half way
/// through a change, so a poisoned one is as good.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The account is closed: there is nothing to read.
#[derive(Debug, PartialEq, Eq)]
struct Closed;

impl OwnNotices {
    /// The notices of no account yet, which count what the person asks for in
    /// `running`.
    pub(super) fn counted_in(running: Commands) -> Self {
        Self {
            running,
            ..Self::default()
        }
    }

    /// Holds the account of `handle` from now on.
    pub(super) fn hold(&self, handle: &Handle) {
        let held = Held {
            wake: Arc::new(TurnMutex::new(handle.own_device_notice_wake())),
            handle: handle.clone(),
            turn: Arc::new(TurnMutex::new(())),
        };
        *locked(&self.held) = Some(held);
    }

    /// Holds no account any more, and gives back the session it held. A call
    /// that waits can hold it a little longer, so the session ends by a close
    /// and not by the last clone.
    pub(super) fn forget(&self) -> Option<Handle> {
        locked(&self.numbers).known.clear();
        locked(&self.held).take().map(|held| held.handle)
    }

    fn held(&self) -> Option<Held> {
        locked(&self.held).clone()
    }

    /// The state of this device and the changes that wait. Without an open
    /// account nothing can be read.
    pub(super) async fn read(&self) -> OwnChanges {
        let _running = self.running.begin();
        let Some(held) = self.held() else {
            return OwnChanges::NOT_READ;
        };
        self.read_from(&held).await.unwrap_or(OwnChanges::NOT_READ)
    }

    /// The next read, once the list changed; `None` once the account is
    /// closed. A device that was removed is told with its changes not read:
    /// the app locks, and nothing asked meanwhile holds that up. The next
    /// unlock reads them.
    pub(super) async fn next(&self) -> Option<OwnChanges> {
        let held = self.held()?;
        let mut wake = held.wake.lock().await;
        wake.next().await?;
        // An answer holds the turn while it waits for the command that runs,
        // and a node that says nothing makes that long. So a removal is looked
        // for before the turn, and again at each change that comes meanwhile.
        let _turn = loop {
            if state_of(&held).await.ok()? == Ok(ThisDevice::Removed) {
                return Some(OwnChanges {
                    this_device: Ok(ThisDevice::Removed),
                    changes: Err(NotRead),
                });
            }
            tokio::select! {
                turn = held.turn.lock() => break turn,
                changed = wake.next() => changed?,
            }
        };
        let this_device = state_of(&held).await.ok()?;
        let changes = if this_device == Ok(ThisDevice::Removed) {
            Err(NotRead)
        } else {
            self.list_of(&held).await.ok()?
        };
        Some(OwnChanges {
            this_device,
            changes,
        })
    }

    /// Stores `answer` for the change `asked`.
    pub(super) async fn answer(
        &self,
        asked: OwnChangeId,
        answer: OwnAnswer,
    ) -> Result<(), AnswerFault> {
        let _running = self.running.begin();
        let held = self.held().ok_or(AnswerFault::NotSaved)?;
        let _turn = held.turn.lock().await;
        let change = locked(&self.numbers).change(asked);
        let change = change.ok_or(AnswerFault::Gone)?;
        taken(|| {
            held.handle
                .answer_own_device_change(change, answer_of(answer))
        })
        .await
        .map_err(|error| answer_fault(&error))
    }

    async fn read_from(&self, held: &Held) -> Result<OwnChanges, Closed> {
        let _turn = held.turn.lock().await;
        Ok(OwnChanges {
            this_device: state_of(held).await?,
            changes: self.list_of(held).await?,
        })
    }

    /// The changes of the account of `held` that wait for an answer.
    async fn list_of(&self, held: &Held) -> Result<Result<Vec<OwnChange>, NotRead>, Closed> {
        match taken(|| held.handle.own_device_notices()).await {
            Ok(listed) => {
                let mut numbers = locked(&self.numbers);
                numbers.take(&listed);
                Ok(changes_of(&listed, &numbers))
            }
            Err(error) => fault_of(&error).map(Err),
        }
    }
}

/// Whether this device belongs to the account of `held`.
async fn state_of(held: &Held) -> Result<Result<ThisDevice, NotRead>, Closed> {
    match taken(|| standing::of_this_device(&held.handle)).await {
        Ok(Standing::InAccount) => Ok(Ok(ThisDevice::InAccount)),
        Ok(Standing::Removed) => Ok(Ok(ThisDevice::Removed)),
        Ok(Standing::NotRead) => Ok(Err(NotRead)),
        Err(error) => fault_of(&error).map(Err),
    }
}

/// The changes `listed` in the types of the port. A change that names nothing
/// cannot be shown, so it counts as a list that was not read.
fn changes_of(listed: &[OwnDeviceChange], numbers: &Numbers) -> Result<Vec<OwnChange>, NotRead> {
    listed
        .iter()
        .map(|change| {
            let parts = change.notices().iter().map(part_of).collect();
            numbers
                .of(change.id())
                .and_then(|id| OwnChange::new(id, parts))
                .ok_or(NotRead)
        })
        .collect()
}

/// The part of the port for the stored notice `notice`.
fn part_of(notice: &StoredNotice) -> ChangePart {
    ChangePart {
        kind: kind_of(notice.notice().kind()),
        fingerprint: notice
            .notice()
            .key()
            .map(|(_, key)| DeviceFingerprintText::new(DeviceFingerprint::of(&key).to_string())),
        count: notice.removed_count(),
        seen_unix_s: notice.raised_at_unix_seconds(),
    }
}

/// The kind of the port for the kind `kind` of the library.
const fn kind_of(kind: OwnDeviceNoticeKind) -> OwnChangeKind {
    match kind {
        OwnDeviceNoticeKind::DeviceAdded => OwnChangeKind::DeviceAdded,
        OwnDeviceNoticeKind::DeviceAddedAndRemoved => OwnChangeKind::DeviceAddedAndRemoved,
        OwnDeviceNoticeKind::SiblingRemoved => OwnChangeKind::SiblingRemoved,
        OwnDeviceNoticeKind::ThisDeviceRemoved => OwnChangeKind::ThisDeviceRemoved,
        OwnDeviceNoticeKind::ThisDeviceDisplaced => OwnChangeKind::ThisDeviceDisplaced,
        OwnDeviceNoticeKind::ObservationFull => OwnChangeKind::ObservationFull,
    }
}

/// The answer of the library for the answer `answer` of the person.
const fn answer_of(answer: OwnAnswer) -> NoticeAnswer {
    match answer {
        OwnAnswer::Mine => NoticeAnswer::Mine,
        OwnAnswer::NotMine => NoticeAnswer::NotMine,
    }
}

/// The answer of the call `ask` makes, once the account takes it. A full queue
/// took nothing, so the call is made again after a pause: the wake that led to
/// a read comes once, and an answer the account never got did not fail. The end
/// of the account ends it.
async fn taken<T, C>(mut ask: impl FnMut() -> C) -> Result<T, HandleError>
where
    C: Future<Output = Result<T, HandleError>>,
{
    loop {
        match ask().await {
            Err(HandleError::Busy) => tokio::time::sleep(BUSY_PAUSE).await,
            answered => return answered,
        }
    }
}

/// What a refused read means: a closed account, or a profile that cannot be
/// read.
const fn fault_of(error: &HandleError) -> Result<NotRead, Closed> {
    match error {
        HandleError::Closed | HandleError::ActorPanicked => Err(Closed),
        _ => Ok(NotRead),
    }
}

/// What a refused answer means: a change that does not wait any more, or an
/// answer the profile did not take.
const fn answer_fault(error: &HandleError) -> AnswerFault {
    match error {
        HandleError::OwnDeviceAnswer(_) => AnswerFault::Gone,
        _ => AnswerFault::NotSaved,
    }
}

#[cfg(test)]
mod tests;
