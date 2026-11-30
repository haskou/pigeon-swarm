// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: it states the queue bound of threat T9.
//!
//! The events of the own-device notice (ADR 0027 section 2.5): one async stream
//! that every front end reads the same way, a plain channel with no runtime
//! flavour or platform `cfg`. No switch turns the events off (section 2.5,
//! threat T9): a commit that raised notices always queues
//! [`OwnDeviceEvent::OwnDeviceListNotice`] after the commit, and every unlock
//! queues [`OwnDeviceEvent::PendingOwnDeviceListNotices`] while a notice is
//! pending. The queue is unbounded: a commit's events are bounded by the
//! store's 3 198 notices (section 2.4), but `ObservationFull` is reset, not
//! added, so each list of a higher version at the cap queues one more event,
//! and each needs a list the seed holder signed with both signatures, at most
//! one per own-list fetch (2.2). The store keeps the notices
//! (`Profile::pending_own_device_notices`).

use std::sync::Mutex;

use pigeon_store::own_device_notices::{ChangeId, StoredNotice};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

/// What a front end hears about the account's own `DeviceList` (ADR 0027
/// section 2.5). Public data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnDeviceEvent {
    /// One commit of the observation step raised these notices, all of one
    /// change. Sent after the commit.
    OwnDeviceListNotice {
        /// The change every notice below belongs to; the user answers it as a
        /// whole (`Profile::answer_own_device_list_change`).
        change_id: ChangeId,
        /// The notices of the change, in ascending notice id order.
        notices: Vec<StoredNotice>,
    },
    /// Every notice still pending, reported when the profile is unlocked,
    /// before the main view and before any network request. Sent only while a
    /// notice is pending.
    PendingOwnDeviceListNotices {
        /// The pending notices, in ascending notice id order.
        notices: Vec<StoredNotice>,
    },
}

/// The receiving end of the events of one profile. One per profile: the
/// profile hands it out once ([`Profile::own_device_events`](crate::profile::Profile::own_device_events)).
pub struct OwnDeviceEvents {
    receiver: UnboundedReceiver<OwnDeviceEvent>,
}

impl OwnDeviceEvents {
    /// Waits for the next event; `None` when the profile that made the stream
    /// is gone and every queued event was read.
    pub async fn next(&mut self) -> Option<OwnDeviceEvent> {
        self.receiver.recv().await
    }

    /// The next event if one is queued now.
    #[must_use]
    pub fn try_next(&mut self) -> Option<OwnDeviceEvent> {
        self.receiver.try_recv().ok()
    }
}

/// The sending end the profile keeps, and the receiving end until a front end
/// takes it.
pub(in crate::profile) struct EventHub {
    sender: UnboundedSender<OwnDeviceEvent>,
    receiver: Mutex<Option<UnboundedReceiver<OwnDeviceEvent>>>,
}

impl EventHub {
    /// A hub with an empty queue.
    pub(in crate::profile) fn new() -> Self {
        let (sender, receiver) = unbounded_channel();
        Self {
            sender,
            receiver: Mutex::new(Some(receiver)),
        }
    }

    /// Queues `event`. A stream that was taken and dropped swallows it: the
    /// notices stay in the store and are reported at the next unlock.
    pub(in crate::profile) fn emit(&self, event: OwnDeviceEvent) {
        // A closed channel means the front end dropped its stream.
        let _ = self.sender.send(event);
    }

    /// Hands out the stream the first time, `None` afterwards.
    pub(in crate::profile) fn take(&self) -> Option<OwnDeviceEvents> {
        let mut slot = self
            .receiver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.take().map(|receiver| OwnDeviceEvents { receiver })
    }
}
