// SPDX-License-Identifier: AGPL-3.0-only
//! The queries and the answer of the own-device notice (ADR 0027 sections 2.4
//! and 2.5; card PS-804): the event stream, the pending notices, the one
//! answer per change and the observed set. Nothing here signs, sends or
//! changes a list; the observation step that raises the notices is in the
//! parent module.

use pigeon_crypto::{
    account::AccountId,
    identity_records::device_list::observation::{notice::NoticeAnswer, observed_set::ObservedSet},
};
use pigeon_store::{
    database::Database,
    error::{OwnDeviceError, StoreError},
    own_device_notices::{self, ChangeId, StoredNotice},
};

use super::{EventHub, OwnDeviceEvent, OwnDeviceEvents, own_store_error};
use crate::{error::SdkError, profile::Profile};

/// Why an answer to a change was not taken (ADR 0027 section 2.4: the only
/// way out of `pending`, typed). Carries no key and no record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AnswerError {
    /// No notice has this change id.
    #[error("no own-device notice has this change id")]
    UnknownChange,
    /// The change was answered already; an answer is given once and changes
    /// nothing afterwards.
    #[error("this own-device change is already answered")]
    AlreadyAnswered,
    /// The notices could not be read or written.
    #[error(transparent)]
    Own(SdkError),
}

impl EventHub {
    /// A hub whose queue starts with the pending notices of `database`, if
    /// any: the report at every unlock, before the main view and before any
    /// network request (ADR 0027 section 2.4). Read from the store only, so a
    /// notice raised just before a crash or a lock is shown.
    pub(in crate::profile) fn at_unlock(database: &Database) -> Result<Self, StoreError> {
        let hub = Self::new();
        let pending = own_device_notices::pending_notices(database)?;
        if !pending.is_empty() {
            hub.emit(OwnDeviceEvent::PendingOwnDeviceListNotices { notices: pending });
        }
        Ok(hub)
    }
}

impl Profile {
    /// The stream of the own-device notice events (ADR 0027 section 2.5): one
    /// stream per profile, handed out the first time and `None` afterwards.
    /// Its first event is the pending notices of this unlock, when there are
    /// some.
    #[must_use]
    pub fn own_device_events(&self) -> Option<OwnDeviceEvents> {
        self.events.take()
    }

    /// The notices still pending, in ascending notice id order, read from the
    /// store with no network request (ADR 0027 section 2.5).
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] for a notices record that does not
    /// decode; [`SdkError::Store`].
    pub fn pending_own_device_notices(&self) -> Result<Vec<StoredNotice>, SdkError> {
        own_device_notices::pending_notices(&self.database).map_err(own_store_error)
    }

    /// Answers one change, every notice of it, `Mine` or `NotMine`: the only
    /// way out of `pending` (ADR 0027 section 2.4). The answer is local: it
    /// signs nothing, revokes nothing and sends nothing.
    ///
    /// # Errors
    /// [`AnswerError::UnknownChange`] when no notice has `change_id`;
    /// [`AnswerError::AlreadyAnswered`] when the change was answered (nothing
    /// changes); [`AnswerError::Own`] for a record that does not decode or a
    /// store failure.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`StoreError` is an error enum, not a state: two variants map by name and every other store error is kept as it is"
    )]
    pub fn answer_own_device_list_change(
        &self,
        change_id: ChangeId,
        answer: NoticeAnswer,
    ) -> Result<(), AnswerError> {
        own_device_notices::answer(&self.database, change_id, answer).map_err(|error| match error {
            StoreError::OwnDevice(OwnDeviceError::NoticeChangeUnknown) => {
                AnswerError::UnknownChange
            }
            StoreError::OwnDevice(OwnDeviceError::NoticeChangeAnswered) => {
                AnswerError::AlreadyAnswered
            }
            other => AnswerError::Own(own_store_error(other)),
        })
    }

    /// The observed set of the own account: every device key any verified own
    /// list has shown this device, with its state (ADR 0027 section 2.1). The
    /// device list screen shows it. Empty while the profile has no baseline.
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] for a stored set or anchor that does not
    /// decode; [`SdkError::Store`].
    pub fn observed_device_set(&self, account_id: &AccountId) -> Result<ObservedSet, SdkError> {
        own_device_notices::load_observed_set(&self.database, account_id).map_err(own_store_error)
    }

    /// The anchor of the profile (own key, listing id L, baseline tombstone
    /// set T), for the tests that restart a profile.
    #[cfg(test)]
    pub(crate) fn observation_anchor(
        &self,
        account_id: &AccountId,
    ) -> Result<
        Option<pigeon_crypto::identity_records::device_list::observation::anchor::OwnDeviceAnchor>,
        SdkError,
    > {
        own_device_notices::load_own_anchor(&self.database, account_id).map_err(own_store_error)
    }
}
