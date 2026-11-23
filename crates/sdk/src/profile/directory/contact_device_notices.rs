// SPDX-License-Identifier: AGPL-3.0-only
//! The notice of a removed contact device (ADR 0011 section 2.6, merge list,
//! point 6.6): when a contact's revoked set gains a key, the profile keeps one
//! notice, tells the front end after the commit, and tells it again at every
//! unlock until the user acknowledges it. The safety number stays and sending
//! to the contact's other devices goes on, so this notice is the only signal.
//!
//! The pattern is the one of the own-device notice (ADR 0027 section 2.5): the
//! store keeps the notices (`pigeon_store::contact_device_notices`), written in
//! the transaction that stores the revocation, so a front end that never reads
//! the stream (a command line, a bot, a client that was closed) loses nothing,
//! and [`Profile::pending_contact_device_notices`] reports them from the store
//! with no network request. The stream is a plain channel: no runtime flavour,
//! no thread, no platform `cfg`. Nothing here is secret: keys and ids that every
//! verified `DeviceList` shows.
//!
//! One notice per key **newly** in the revoked set of a contact that was
//! already stored: the first sight of a contact raises none (its list is the
//! baseline, not a change), a replay of a list the contact already learned
//! raises none (the diff is by key against the stored set), and an
//! acknowledged notice is never raised again for the same key.

use std::sync::Mutex;

use pigeon_crypto::account::AccountId;
use pigeon_platform::clock::{Clock, SystemClock};
use pigeon_store::{
    contact_device_notices::{self, ContactDeviceNotice},
    contacts::{ContactRecord, RevokedKey},
    database::{Database, Transaction},
    error::StoreError,
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::error::SdkError;
use crate::profile::{Profile, wall_clock::unix_seconds};

/// What a front end hears about the devices of its contacts. Public data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContactDeviceEvent {
    /// One commit stored a revocation that removed these devices from their
    /// contacts' lists, one notice per device in ascending order of the contact
    /// and then of the key. Sent after the commit; a rolled-back commit sends
    /// nothing.
    ContactDeviceRemoved {
        /// The notices the commit raised.
        notices: Vec<ContactDeviceNotice>,
    },
    /// Every notice still pending, reported when the profile is unlocked, before
    /// the main view and before any network request. Sent only while a notice is
    /// pending.
    PendingContactDeviceNotices {
        /// The pending notices.
        notices: Vec<ContactDeviceNotice>,
    },
}

/// The receiving end of the contact device events of one profile. One per
/// profile: the profile hands it out once
/// ([`Profile::contact_device_events`]).
pub struct ContactDeviceEvents {
    receiver: UnboundedReceiver<ContactDeviceEvent>,
}

impl ContactDeviceEvents {
    /// Waits for the next event; `None` when the profile that made the stream is
    /// gone and every queued event was read.
    pub async fn next(&mut self) -> Option<ContactDeviceEvent> {
        self.receiver.recv().await
    }

    /// The next event if one is queued now.
    #[must_use]
    pub fn try_next(&mut self) -> Option<ContactDeviceEvent> {
        self.receiver.try_recv().ok()
    }
}

/// The sending end the profile keeps, and the receiving end until a front end
/// takes it. The queue is unbounded: a commit sends one event of at most one
/// notice per revoked key (`MAX_REVOKED_KEYS` per contact), and a revocation
/// that raised a notice is never raised again.
pub(in crate::profile) struct ContactEventHub {
    sender: UnboundedSender<ContactDeviceEvent>,
    receiver: Mutex<Option<UnboundedReceiver<ContactDeviceEvent>>>,
}

impl ContactEventHub {
    /// A hub whose queue starts with the pending notices of `database`, if any:
    /// the report at every unlock. Read from the store only, so a notice raised
    /// just before a crash or a lock is shown.
    pub(in crate::profile) fn at_unlock(database: &Database) -> Result<Self, StoreError> {
        let (sender, receiver) = unbounded_channel();
        let hub = Self {
            sender,
            receiver: Mutex::new(Some(receiver)),
        };
        let pending = contact_device_notices::pending(database)?;
        if !pending.is_empty() {
            hub.send(ContactDeviceEvent::PendingContactDeviceNotices { notices: pending });
        }
        Ok(hub)
    }

    /// Queues the removal of `notices` (nothing when there are none), after the
    /// commit that stored them. A stream that was taken and dropped swallows it:
    /// the notices stay in the store and are reported at the next unlock.
    pub(in crate::profile) fn removed(&self, notices: Vec<ContactDeviceNotice>) {
        if !notices.is_empty() {
            self.send(ContactDeviceEvent::ContactDeviceRemoved { notices });
        }
    }

    fn send(&self, event: ContactDeviceEvent) {
        // A closed channel means the front end dropped its stream.
        let _ = self.sender.send(event);
    }

    /// Hands out the stream the first time, `None` afterwards.
    fn take(&self) -> Option<ContactDeviceEvents> {
        let mut slot = self
            .receiver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.take().map(|receiver| ContactDeviceEvents { receiver })
    }
}

/// The local time of a notice, in Unix seconds, read from `clock`: display
/// only, never used for a decision (ADR 0027 section 2.4). A clock before 1970
/// reads as 0 here, though `unix_seconds` refuses it: the notice is shown and
/// never compared, so a skewed clock must not refuse an observation. The
/// notice of a removed contact device and the own-device notice
/// (`devices/own_observation`) both take their time from it; it lives here
/// because `devices` may import `directory` and not the reverse.
pub(in crate::profile) fn notice_seconds(clock: &dyn Clock) -> u64 {
    unix_seconds(clock).unwrap_or(0)
}

/// Raises, inside `transaction`, the notices of the revoked `entries` that the
/// record replacing `held` newly holds: one per entry, none when no contact was
/// stored before (first sight, the list is the baseline). The caller sends the
/// returned notices as an event after the transaction commits.
pub(in crate::profile) fn raise(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    held: Option<&ContactRecord>,
    entries: &[RevokedKey],
) -> Result<Vec<ContactDeviceNotice>, StoreError> {
    if held.is_none() {
        return Ok(Vec::new());
    }
    contact_device_notices::raise_in(
        transaction,
        account_id,
        entries,
        notice_seconds(&SystemClock),
    )
}

impl Profile {
    /// The stream of the contact device events: one stream per profile, handed
    /// out the first time and `None` afterwards. Its first event is the pending
    /// notices of this unlock, when there are some.
    #[must_use]
    pub fn contact_device_events(&self) -> Option<ContactDeviceEvents> {
        self.contact_events.take()
    }

    /// The notices still pending, read from the store with no network request:
    /// one per device a contact's list removed that the user has not
    /// acknowledged, in ascending order of the contact and then of the key.
    ///
    /// # Errors
    /// [`SdkError::Store`] with `ContactDeviceNoticesMalformed` for a record
    /// that does not decode or belongs to no stored contact.
    pub fn pending_contact_device_notices(&self) -> Result<Vec<ContactDeviceNotice>, SdkError> {
        Ok(contact_device_notices::pending(&self.database)?)
    }

    /// Acknowledges `notices`: the user has seen that these devices were
    /// removed. They are not pending any more and are not raised again, because
    /// the contact keeps the key as revoked. A notice that is not pending is
    /// ignored. Local only: it changes no contact, session or list.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a record that does not decode (nothing is
    /// changed) or a store failure.
    pub fn acknowledge_contact_device_notices(
        &self,
        notices: &[ContactDeviceNotice],
    ) -> Result<(), SdkError> {
        Ok(contact_device_notices::acknowledge(
            &self.database,
            notices,
        )?)
    }
}

#[cfg(test)]
mod tests;
