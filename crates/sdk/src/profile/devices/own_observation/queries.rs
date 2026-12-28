// SPDX-License-Identifier: AGPL-3.0-only
//! The queries and the answer of the own-device notice (ADR 0027 sections 2.4
//! and 2.5): the event stream, the pending notices, the one answer per change
//! and the observed set. Nothing here signs, sends or changes a list; the
//! observation step that raises the notices is in the parent module.

use pigeon_crypto::{
    account::AccountId,
    identity_records::device_list::observation::{observed_set::ObservedSet, raw::RawObservation},
};
use pigeon_store::{
    error::{OwnDeviceError, StoreError},
    own_device_notices,
};

use tokio::sync::watch;

use super::{
    ChangeId, NoticeAnswer, OwnDeviceEvent, OwnDeviceEvents, StoredNotice, own_store_error,
};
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

impl Profile {
    /// The stream of the own-device notice events (ADR 0027 section 2.5): one
    /// stream per profile, handed out the first time and `None` afterwards.
    /// It is made here, from the store: its first event is the pending notices
    /// of this moment, when there are some, and every commit after it queues
    /// its own event. Nothing is queued before the stream is taken.
    ///
    /// # Errors
    /// `OwnRecordInvalid` for a notices record that does not decode, `Store`;
    /// no stream is made then, and a later call reads again.
    pub fn own_device_events(&self) -> Result<Option<OwnDeviceEvents>, SdkError> {
        self.events.take(|| {
            let pending = self.pending_own_device_notices()?;
            Ok((!pending.is_empty())
                .then_some(OwnDeviceEvent::PendingOwnDeviceListNotices { notices: pending }))
        })
    }

    /// The notices still pending, in ascending notice id order, read from the
    /// store with no network request (ADR 0027 section 2.5).
    ///
    /// # Errors
    /// `OwnRecordInvalid` for a record that does not decode, `Store`.
    pub fn pending_own_device_notices(&self) -> Result<Vec<StoredNotice>, SdkError> {
        let pending =
            own_device_notices::pending_notices(&self.database).map_err(own_store_error)?;
        Ok(pending.iter().map(StoredNotice::from_store).collect())
    }

    /// A receiver of the wake that fires after a commit that raised notices
    /// and after an answer (ADR 0028 section 2.9): the owned handle takes it
    /// once and keeps it.
    pub(crate) fn own_device_notice_wake(&self) -> watch::Receiver<()> {
        self.events.subscribe_wake()
    }

    /// Answers one change, every notice of it, `Mine` or `NotMine`: the only
    /// way out of `pending` (ADR 0027 section 2.4). Local: signs, revokes and
    /// sends nothing. A taken answer wakes the owned handle, so another view of
    /// the same notices lists them again.
    ///
    /// # Errors
    /// `UnknownChange`, `AlreadyAnswered` (nothing changes), `Own`.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`StoreError` is an error enum, not a state: two variants map by name and every other store error is kept as it is"
    )]
    pub fn answer_own_device_list_change(
        &self,
        change_id: ChangeId,
        answer: NoticeAnswer,
    ) -> Result<(), AnswerError> {
        own_device_notices::answer(&self.database, change_id.to_store(), answer.to_crypto())
            .map_err(|error| match error {
                StoreError::OwnDevice(OwnDeviceError::NoticeChangeUnknown) => {
                    AnswerError::UnknownChange
                }
                StoreError::OwnDevice(OwnDeviceError::NoticeChangeAnswered) => {
                    AnswerError::AlreadyAnswered
                }
                other => AnswerError::Own(own_store_error(other)),
            })
            .inspect(|()| self.events.wake())
    }

    /// The observed set of the own account: every device key any verified own
    /// list has shown this device, with its state (ADR 0027 section 2.1). Empty
    /// while the profile has no baseline.
    ///
    /// # Errors
    /// `OwnRecordInvalid` for a set or anchor that does not decode, `Store`.
    pub(crate) fn observed_device_set(
        &self,
        account_id: &AccountId,
    ) -> Result<ObservedSet, SdkError> {
        own_device_notices::load_observation(&self.database, account_id)
            .map(|(observed, _)| observed)
            .map_err(own_store_error)
    }

    /// The observed set of the own account for a read that only denies, `None`
    /// while the profile has no baseline: the layout of the set and of its
    /// anchor is checked whole and no key is (ADR 0027 section 2.4).
    ///
    /// # Errors
    /// `OwnRecordInvalid` for a set or anchor whose layout is wrong, `Store`.
    pub(in crate::profile) fn raw_observation(&self) -> Result<Option<RawObservation>, SdkError> {
        own_device_notices::load_raw_observation(&self.database, &self.account_id)
            .map_err(own_store_error)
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
        own_device_notices::load_observation(&self.database, account_id)
            .map(|(_, anchor)| anchor)
            .map_err(own_store_error)
    }
}
