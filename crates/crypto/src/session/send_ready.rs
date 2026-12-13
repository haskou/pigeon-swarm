// SPDX-License-Identifier: AGPL-3.0-only
//! The decision of rule R3 and the proof it mints (ADR 0011 section 2.6.5):
//! [`SendReadyConfirmation::decide`] confirms a bound session's remote device
//! from the `DeviceList` a node served for this send, and
//! `Session::confirm_send_ready` takes the confirmation by value, so no code
//! promotes a bound session without this decision.
//!
//! The checks run in this order, cheap and most general first: the accounts of
//! the fetched list, the held list, the stored state, the keys and the device
//! agree; the stored state is the one the held list was made from; then the
//! fetched bytes are read. Nothing is signed or hashed before the first two
//! steps. The version rule is the join and stale step of the contact
//! acceptance (`VerifiedDeviceList::learn_from_stale` and `verify`): only the
//! list that became the newest the verifier holds, or the held list itself,
//! confirms; the stored revocations are applied to it.

use super::peer::SessionPeer;
use crate::error::RecordError;
use crate::identity_records::AccountKeys;
use crate::identity_records::device_list::reload::StoredReloadState;
use crate::identity_records::device_list::{StaleListOutcome, VerifiedDeviceList};
use crate::identity_records::fetched::FetchedDeviceList;

/// The proof that a `DeviceList` fetched for this send confirms the remote
/// device of a bound session (rule R3). Public data.
///
/// Made only by [`SendReadyConfirmation::decide`]; it has a private record and
/// no `Clone`, `Copy`, `Default` or `From`, so one confirmation is spent by one
/// `Session::confirm_send_ready`.
#[must_use = "a confirmation promotes a session only when it is spent by confirm_send_ready"]
#[derive(Debug, PartialEq, Eq)]
pub struct SendReadyConfirmation {
    record: SessionPeer,
}

/// What [`SendReadyConfirmation::decide`] found. Public data.
#[expect(
    clippy::exhaustive_enums,
    reason = "the three answers of rule R3: a new one has to break every caller that matches it"
)]
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum R3Outcome {
    /// The fetched list is the newest the verifier holds, or the held list
    /// itself, and names the record's key as the active holder of its id.
    Confirmed(SendReadyConfirmation),
    /// The list gives the record's id to another key, or revokes the record's
    /// key.
    AnotherHolder,
    /// The fetched list is not the newest the verifier holds: older, or another
    /// list signed for the held version.
    NotConfirmed,
}

impl SendReadyConfirmation {
    /// Decides rule R3 for the device `record` from `fetched`, the list a node
    /// served for this send. `held` is the list the verifier holds for the
    /// account before this fetch, `held_bytes` its newest signed bytes,
    /// `state` the stored state `held` was made from and `keys` the account's
    /// verified keys. When the fetched bytes equal `held_bytes` they are
    /// verified like any other list and confirm only at the version of `held`,
    /// so `held_bytes` cannot make a served list confirm itself.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when the accounts of `fetched`, `held`,
    /// `state`, `keys` and `record` are not one;
    /// [`RecordError::InvalidJoinState`] when `held` is not the list `state`
    /// was made from; the errors of `VerifiedDeviceList::verify` and
    /// `learn_from_stale` for fetched bytes that are not a canonical, signed
    /// list of the account.
    pub fn decide(
        fetched: &FetchedDeviceList,
        held: &VerifiedDeviceList,
        held_bytes: &[u8],
        state: &StoredReloadState,
        keys: &AccountKeys,
        record: &SessionPeer,
    ) -> Result<R3Outcome, RecordError> {
        let account = held.account_id();
        if fetched.account_id() != account
            || state.account_id() != account
            || keys.account_id() != account
            || record.device().account_id() != account
        {
            return Err(RecordError::WrongAccount);
        }
        if !state.is_carried_by(held) {
            return Err(RecordError::InvalidJoinState);
        }
        let Some(newest) = newest_list(fetched.bytes(), held, held_bytes, keys)? else {
            return Ok(R3Outcome::NotConfirmed);
        };
        let joined = newest.with_trusted_revocations(state.revocations())?;
        let device = record.device();
        if joined.active_device(device.device_id()) == Some(*device) {
            Ok(R3Outcome::Confirmed(Self { record: *record }))
        } else {
            Ok(R3Outcome::AnotherHolder)
        }
    }

    /// The device this confirmation names; the confirmation is spent.
    pub(super) const fn into_record(self) -> SessionPeer {
        self.record
    }
}

/// The list the verifier holds after it accepts `fetched_bytes`, or `None` when
/// the fetched list did not become the newest: the held list when the bytes are
/// the held bytes and verify at the held version, the join of the held list and the fetched one when it is
/// newer, nothing for an older list or another list of the held version.
fn newest_list(
    fetched_bytes: &[u8],
    held: &VerifiedDeviceList,
    held_bytes: &[u8],
    keys: &AccountKeys,
) -> Result<Option<VerifiedDeviceList>, RecordError> {
    if fetched_bytes == held_bytes {
        // `held_bytes` is the caller's word that these bytes are the list `held`
        // was made from; the fetched bytes are verified all the same and must be
        // at the version of `held`, so a caller that passes other bytes confirms
        // nothing (a correct caller always meets this equal version).
        let verified = VerifiedDeviceList::verify(fetched_bytes, keys, None)?;
        return Ok((verified.version() == held.version()).then(|| held.clone()));
    }
    match VerifiedDeviceList::learn_from_stale(fetched_bytes, keys, held)? {
        StaleListOutcome::NotStale => {
            VerifiedDeviceList::verify(fetched_bytes, keys, Some(held)).map(Some)
        }
        StaleListOutcome::Learned(_) | StaleListOutcome::NothingNew => Ok(None),
    }
}
