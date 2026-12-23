// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: it states the queue bound of threat T9.
//!
//! The events of the own-device notice (ADR 0027 section 2.5): one async stream
//! that every front end reads the same way, a plain channel with no runtime
//! flavour or platform `cfg`. No switch turns the events off (section 2.5,
//! threat T9): a commit that raised notices queues
//! [`OwnDeviceEvent::OwnDeviceListNotice`] after the commit, and the stream
//! starts with [`OwnDeviceEvent::PendingOwnDeviceListNotices`] while a notice
//! is pending. The stream and its queue exist only once it is taken, so a
//! front end that never takes it (the owned handle) has no queue. The queue is
//! unbounded: a commit's events are bounded by the
//! store's 3 199 notices (section 2.4), but `ObservationFull` is reset, not
//! added, so each list of a higher version at the cap queues one more event,
//! and each needs a list the seed holder signed with both signatures, at most
//! one per own-list fetch (2.2). The store keeps the notices
//! (`Profile::pending_own_device_notices`).
//!
//! The owned handle reads no payload. It takes the wake instead (ADR 0028
//! section 2.9): a `watch` with no payload that fires after a commit that raised
//! notices, whether or not they can be read back, and after an answer. Several
//! firings before a read are one wake, so it needs no bound.

use std::sync::Mutex;

use tokio::sync::{
    mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    watch,
};

use super::{ChangeId, StoredNotice};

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
    /// Every notice still pending, reported when the stream is taken, before
    /// the main view and before any network request. Sent only while a notice
    /// is pending.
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

/// The sending end of the stream, made when the stream is taken, and the wake.
pub(in crate::profile) struct EventHub {
    stream: Mutex<Stream>,
    /// The wake of the owned handle: the notices changed, read them again.
    wake: watch::Sender<()>,
}

/// Where the stream of events stands.
enum Stream {
    /// Nobody took it: no queue exists and a raise queues nothing.
    NotTaken,
    /// It was taken: the sending end the raises queue into.
    Taken(UnboundedSender<OwnDeviceEvent>),
}

impl EventHub {
    /// A hub with no stream taken.
    pub(in crate::profile) fn new() -> Self {
        Self {
            stream: Mutex::new(Stream::NotTaken),
            wake: watch::Sender::new(()),
        }
    }

    /// Tells every subscriber of the wake that the stored notices changed. Fires with
    /// no subscriber too, and never fails.
    pub(in crate::profile) fn wake(&self) {
        self.wake.send_replace(());
    }

    /// A receiver of the wake, with nothing unseen: it ends when the hub is dropped.
    pub(in crate::profile) fn subscribe_wake(&self) -> watch::Receiver<()> {
        self.wake.subscribe()
    }

    /// Whether the stream was taken: only then does a raise read its notices
    /// back and queue an event.
    pub(in crate::profile) fn is_taken(&self) -> bool {
        matches!(*self.lock(), Stream::Taken(_))
    }

    /// Queues `event` for a taken stream. A stream that was taken and dropped
    /// swallows it: the notices stay in the store and are reported when the
    /// next stream is taken, at the next unlock.
    pub(in crate::profile) fn emit(&self, event: OwnDeviceEvent) {
        if let Stream::Taken(sender) = &*self.lock() {
            // A closed channel means the front end dropped its stream.
            let _ = sender.send(event);
        }
    }

    /// Makes the stream the first time, starting with `first` (the pending
    /// notices, read by `read_first` while the stream is not yet visible to a
    /// raise, so no event is lost or repeated), and gives `None` afterwards. A
    /// failing read makes no stream: the next call reads again.
    pub(in crate::profile) fn take<E>(
        &self,
        read_first: impl FnOnce() -> Result<Option<OwnDeviceEvent>, E>,
    ) -> Result<Option<OwnDeviceEvents>, E> {
        let mut stream = self.lock();
        if matches!(*stream, Stream::Taken(_)) {
            return Ok(None);
        }
        let first = read_first()?;
        let (sender, receiver) = unbounded_channel();
        if let Some(event) = first {
            // The receiver is held here, so the channel is open.
            let _ = sender.send(event);
        }
        *stream = Stream::Taken(sender);
        Ok(Some(OwnDeviceEvents { receiver }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Stream> {
        self.stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
