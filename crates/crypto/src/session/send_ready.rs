// SPDX-License-Identifier: AGPL-3.0-only
//! The decision of rule R3 and the proof it mints (ADR 0011 section 2.6.5):
//! [`SendReadyConfirmation::decide`] confirms a bound session's remote device
//! from the `DeviceList` a node served for this send, and
//! [`SendReadyConfirmation::decide_answers`] from every answer of one rotation
//! (the linking reply, ADR 0025 section 9.7); the one answer is the rule on a
//! set of one. `Session::confirm_send_ready` takes the confirmation by value.
//!
//! Order: the accounts, the held list and its stored state agree (no
//! signature before); the answers are read (`device_list::answers`); the
//! record's key must be the active holder of its id in the held list joined
//! with the answers and the stored revocations, else another holder; only a
//! verified answer at the newest version reached, or the held list served
//! again, confirms, never beside a fork or after an early stop.

use super::peer::SessionPeer;
use crate::account::AccountId;
use crate::error::RecordError;
use crate::identity_records::AccountKeys;
use crate::identity_records::device_list::VerifiedDeviceList;
use crate::identity_records::device_list::answers::absorb;
use crate::identity_records::device_list::reload::StoredReloadState;
use crate::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};

/// The proof that a `DeviceList` fetched for this send confirms the remote
/// device of a bound session (rule R3). Public data.
///
/// Made only by [`SendReadyConfirmation::decide`] and
/// [`SendReadyConfirmation::decide_answers`]; it has a private record and no
/// `Clone`, `Copy`, `Default` or `From`, so one confirmation is spent by one
/// `Session::confirm_send_ready` or one sealed linking reply.
#[must_use = "a confirmation promotes a session only when it is spent by confirm_send_ready"]
#[derive(Debug, PartialEq, Eq)]
pub struct SendReadyConfirmation {
    record: SessionPeer,
    /// The newest version of the account's list that the decision verified.
    version: u64,
}

/// What [`SendReadyConfirmation::decide`] found. Public data.
#[expect(
    clippy::exhaustive_enums,
    reason = "the three answers of rule R3: a new one has to break every caller that matches it"
)]
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum R3Outcome {
    /// A verified answer is the newest the verifier reaches, or the held list
    /// served again, and names the record's key as the active holder of its id.
    Confirmed(SendReadyConfirmation),
    /// The lists give the record's id to another key, or revoke the record's
    /// key, whichever answer taught it.
    AnotherHolder,
    /// Nothing confirms: only older answers, another list signed for one
    /// version at or above the held list's (a fork), no answer, or a rotation
    /// that ended early.
    NotConfirmed,
}

/// What the verifier holds, with the record it decides for: the inputs of the
/// rule that do not come from the fetch.
struct Verifier<'a> {
    held: &'a VerifiedDeviceList,
    held_bytes: &'a [u8],
    state: &'a StoredReloadState,
    keys: &'a AccountKeys,
    record: &'a SessionPeer,
}

impl SendReadyConfirmation {
    /// Decides rule R3 for the device `record` from `fetched`, the list a node
    /// served for this send: [`Self::decide_answers`] on that one answer, with
    /// the same inputs.
    ///
    /// # Errors
    ///
    /// As [`Self::decide_answers`].
    pub fn decide(
        fetched: &FetchedDeviceList,
        held: &VerifiedDeviceList,
        held_bytes: &[u8],
        state: &StoredReloadState,
        keys: &AccountKeys,
        record: &SessionPeer,
    ) -> Result<R3Outcome, RecordError> {
        Verifier {
            held,
            held_bytes,
            state,
            keys,
            record,
        }
        .decide(fetched.account_id(), &[fetched.bytes()], AskedNodes::Every)
    }

    /// Decides rule R3 for the device `record` from `answers`, every answer of
    /// one rotation of the fetch. `held` is the list the verifier holds for
    /// the account before this fetch, `held_bytes` its newest signed bytes,
    /// `state` the stored state `held` was made from and `keys` the account's
    /// verified keys. When an answer equals `held_bytes` it is verified like
    /// any other and confirms only at the version of `held`, so `held_bytes`
    /// cannot make a served list confirm itself. An answer that does not decode
    /// or verify teaches nothing and is skipped; a fork counts only between
    /// lists whose signatures verified.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when the accounts of `answers`, `held`,
    /// `state`, `keys` and `record` are not one;
    /// [`RecordError::InvalidJoinState`] when `held` is not the list `state`
    /// was made from; the error of the first answer asked when every answer
    /// failed to decode or verify as a canonical, signed list of the account.
    pub fn decide_answers(
        answers: &FetchedAnswers,
        held: &VerifiedDeviceList,
        held_bytes: &[u8],
        state: &StoredReloadState,
        keys: &AccountKeys,
        record: &SessionPeer,
    ) -> Result<R3Outcome, RecordError> {
        let lists: Vec<&[u8]> = answers.lists().iter().map(Vec::as_slice).collect();
        Verifier {
            held,
            held_bytes,
            state,
            keys,
            record,
        }
        .decide(answers.account_id(), &lists, answers.asked())
    }

    /// The newest version of the account's list the decision reached: the
    /// held list joined with every verified answer. A version number only; no
    /// list or bytes leave with it. The linking wait takes it as its floor, so
    /// a list below what was verified never links the device.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The device this confirmation names; the confirmation is spent.
    pub(super) const fn into_record(self) -> SessionPeer {
        self.record
    }
}

impl Verifier<'_> {
    /// The one rule core: `lists` are the answers asked for `fetched_account`.
    fn decide(
        &self,
        fetched_account: &AccountId,
        lists: &[&[u8]],
        asked: AskedNodes,
    ) -> Result<R3Outcome, RecordError> {
        let account = self.held.account_id();
        agree(&[
            account,
            fetched_account,
            self.state.account_id(),
            self.keys.account_id(),
            self.record.device().account_id(),
        ])?;
        if !self.state.is_carried_by(self.held) {
            return Err(RecordError::InvalidJoinState);
        }
        let absorbed = absorb(lists, self.keys, self.held, self.held_bytes)?;
        let joined = absorbed
            .joined
            .with_trusted_revocations(self.state.revocations())?;
        let device = self.record.device();
        if joined.active_device(device.device_id()) != Some(*device) {
            return Ok(R3Outcome::AnotherHolder);
        }
        if absorbed.fork || !absorbed.newest_answered || asked == AskedNodes::StoppedEarly {
            return Ok(R3Outcome::NotConfirmed);
        }
        Ok(R3Outcome::Confirmed(SendReadyConfirmation {
            record: *self.record,
            version: joined.version(),
        }))
    }
}

/// Whether `accounts` are one account, before any list is read.
///
/// # Errors
///
/// [`RecordError::WrongAccount`] when two of them differ.
pub(super) fn agree(accounts: &[&AccountId]) -> Result<(), RecordError> {
    match accounts.split_first() {
        Some((first, rest)) if rest.iter().any(|account| account != first) => {
            Err(RecordError::WrongAccount)
        }
        _ => Ok(()),
    }
}
