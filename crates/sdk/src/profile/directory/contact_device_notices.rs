// SPDX-License-Identifier: AGPL-3.0-only
//! Doc-dense by design: public API of the notice records.
//!
//! The notice of a removed contact device (ADR 0011 section 2.6, merge point
//! 6.6): when a contact's revoked set gains a key, the profile keeps one
//! notice, tells the front end after the commit and at every unlock until the
//! user acknowledges it. The safety number stays and sending to the other
//! devices goes on, so this notice is the only signal.
//!
//! Like the own-device notice (ADR 0027 section 2.5), the store keeps the
//! notices, written in the transaction that stores the revocation, so a front
//! end that never reads the stream loses nothing. One notice per key a store
//! newly revokes for an already stored contact: none at first sight, none for a
//! replay, never again after an acknowledge. The other keys are counted in
//! [`ContactDevicesRemoved`].

use std::sync::Mutex;

use pigeon_crypto::account::AccountId;
use pigeon_platform::clock::{Clock, SystemClock};
use pigeon_store::{
    contact_device_notices::{
        self, ContactDeviceNotice as StoreContactDeviceNotice,
        ContactDevicesRemoved as StoreContactDevicesRemoved, ContactNotices,
    },
    contacts::{ContactRecord, RevokedKey},
    database::{Database, Transaction},
    error::StoreError,
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::error::SdkError;
use crate::identifiers::AccountId as SdkAccountId;
use crate::identifiers::{DeviceAuthPublicKey, DeviceId};
use crate::profile::{Profile, wall_clock::unix_seconds};

/// One pending notice that names a removed device of a contact. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ContactDeviceNotice(StoreContactDeviceNotice);

impl ContactDeviceNotice {
    /// The contact whose device was removed.
    #[must_use]
    pub fn account_id(&self) -> SdkAccountId {
        SdkAccountId::from_crypto(*self.0.account_id())
    }

    /// The id the removed device had in the contact's list.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        DeviceId::from_crypto(self.0.device_id())
    }

    /// The key of the removed device.
    #[must_use]
    pub const fn key(&self) -> DeviceAuthPublicKey {
        DeviceAuthPublicKey::from_crypto(*self.0.key())
    }

    /// The local time the profile learned of the removal, in Unix seconds: for display only,
    /// never used for a decision.
    #[must_use]
    pub const fn raised_at_unix_seconds(&self) -> u64 {
        self.0.raised_at_unix_seconds()
    }
}

/// The aggregate notice of a contact: how many of its devices were removed whose notice no longer
/// names them (spec section 3.10.4 point 6.6). Public data; it names no device.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ContactDevicesRemoved(StoreContactDevicesRemoved);

impl ContactDevicesRemoved {
    /// The contact whose devices were removed.
    #[must_use]
    pub fn account_id(&self) -> SdkAccountId {
        SdkAccountId::from_crypto(*self.0.account_id())
    }

    /// How many removed devices the notice counts, at least 1, as it was read; it saturates at
    /// `u32::MAX`.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.0.count()
    }

    /// The local time of the last removal it counted, in Unix seconds: for display only, never
    /// used for a decision.
    #[must_use]
    pub const fn raised_at_unix_seconds(&self) -> u64 {
        self.0.raised_at_unix_seconds()
    }
}

/// What the store raised, as the notices of this crate: the device notices and the aggregates.
fn from_store(
    notices: Vec<StoreContactDeviceNotice>,
    removed: Vec<StoreContactDevicesRemoved>,
) -> (Vec<ContactDeviceNotice>, Vec<ContactDevicesRemoved>) {
    (
        notices.into_iter().map(ContactDeviceNotice).collect(),
        removed.into_iter().map(ContactDevicesRemoved).collect(),
    )
}

/// What a front end hears about the devices of its contacts. Public data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContactDeviceEvent {
    /// One commit stored a revocation that removed devices from their
    /// contacts' lists. Sent after the commit; a rolled-back commit sends
    /// nothing.
    ContactDeviceRemoved {
        /// The notices the commit raised that name a device, in ascending
        /// order of the contact and then of the key.
        notices: Vec<ContactDeviceNotice>,
        /// The aggregates the commit added to, as stored after it.
        removed: Vec<ContactDevicesRemoved>,
    },
    /// Every notice still pending, reported when the profile is unlocked, before
    /// the main view and before any network request. Sent only while a notice is
    /// pending.
    PendingContactDeviceNotices {
        /// The pending notices that name a device.
        notices: Vec<ContactDeviceNotice>,
        /// The pending aggregates, at most one per contact.
        removed: Vec<ContactDevicesRemoved>,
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
/// notice per newly revoked key and one aggregate per contact, and a
/// revocation that raised a notice is never raised again.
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
            let (notices, removed) = pending.into_parts();
            let (notices, removed) = from_store(notices, removed);
            hub.send(ContactDeviceEvent::PendingContactDeviceNotices { notices, removed });
        }
        Ok(hub)
    }

    /// Queues the removal of `raised` (nothing when it is empty), after the
    /// commit that stored it. A stream that was taken and dropped swallows it:
    /// the notices stay in the store and are reported at the next unlock.
    pub(in crate::profile) fn removed(&self, raised: ContactNotices) {
        if !raised.is_empty() {
            let (notices, removed) = raised.into_parts();
            let (notices, removed) = from_store(notices, removed);
            self.send(ContactDeviceEvent::ContactDeviceRemoved { notices, removed });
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
/// only, never a decision (ADR 0027 section 2.4). A clock before 1970 reads as
/// 0 though `unix_seconds` refuses it: a skewed clock must not refuse an
/// observation. It lives here because `devices` may import `directory` and not
/// the reverse.
pub(in crate::profile) fn notice_seconds(clock: &dyn Clock) -> u64 {
    unix_seconds(clock).unwrap_or(0)
}

/// Raises, inside `transaction`, the notices of the `entries` that `record`,
/// replacing `held`, newly revokes, and counts in the aggregate every notice of
/// a key `record` does not hold as revoked; nothing when no contact was stored
/// before (first sight, the list is the baseline). The caller sends what it
/// returns as an event after the transaction commits.
pub(in crate::profile) fn raise(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    held: Option<&ContactRecord>,
    record: &ContactRecord,
    entries: &[RevokedKey],
) -> Result<ContactNotices, StoreError> {
    if held.is_none() {
        return Ok(ContactNotices::default());
    }
    contact_device_notices::raise_in(
        transaction,
        account_id,
        record,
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

    /// The notices still pending that name a device, read with no network
    /// request: one per device a contact's list removed that the user has not
    /// acknowledged.
    ///
    /// # Errors
    /// `Store` (`ContactDeviceNoticesMalformed`) for a record that does not
    /// decode.
    pub fn pending_contact_device_notices(&self) -> Result<Vec<ContactDeviceNotice>, SdkError> {
        let (notices, removed) = contact_device_notices::pending(&self.database)?.into_parts();
        Ok(from_store(notices, removed).0)
    }

    /// The aggregates still pending, at most one per contact: how many removed
    /// devices of it the user has not acknowledged whose notice no longer names
    /// the device.
    ///
    /// # Errors
    /// As [`Profile::pending_contact_device_notices`].
    pub fn pending_contact_devices_removed(&self) -> Result<Vec<ContactDevicesRemoved>, SdkError> {
        let (notices, removed) = contact_device_notices::pending(&self.database)?.into_parts();
        Ok(from_store(notices, removed).1)
    }

    /// Acknowledges `notices`: the user has seen these devices removed. They
    /// are not raised again, because the contact keeps the key as revoked.
    /// Local only.
    ///
    /// # Errors
    /// `Store` for a record that does not decode (nothing changed) or a store
    /// failure.
    pub fn acknowledge_contact_device_notices(
        &self,
        notices: &[ContactDeviceNotice],
    ) -> Result<(), SdkError> {
        let notices: Vec<_> = notices.iter().map(|notice| notice.0.clone()).collect();
        Ok(contact_device_notices::acknowledge(
            &self.database,
            &notices,
            &[],
        )?)
    }

    /// Acknowledges the aggregates `removed`: of each contact the largest count
    /// shown is subtracted and the aggregate goes at 0, so a removal counted
    /// after it was read stays pending. Local only.
    ///
    /// # Errors
    /// As [`Profile::acknowledge_contact_device_notices`].
    pub fn acknowledge_contact_devices_removed(
        &self,
        removed: &[ContactDevicesRemoved],
    ) -> Result<(), SdkError> {
        let removed: Vec<_> = removed
            .iter()
            .map(|aggregate| aggregate.0.clone())
            .collect();
        Ok(contact_device_notices::acknowledge(
            &self.database,
            &[],
            &removed,
        )?)
    }
}

#[cfg(test)]
mod tests;
