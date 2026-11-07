// SPDX-License-Identifier: AGPL-3.0-only
//! The lists a contact learns revocations from without taking them as its
//! newest list: a list **older** than the held one, and a **fork**, another
//! list signed for the held version (ADR 0011 section 2.6, merge list, point 6 and 6.1).
//!
//! Both go to the stale step of `VerifiedDeviceList::learn_from_stale`: no
//! signature is verified when nothing is new, and nothing but a tombstone is
//! taken (no listed key, no addition, no id, no version). The contact keeps
//! its newest list and its bytes; the revocation is stored with the rest of
//! the contact's revoked set (`StoredContact::to_record`), so it survives a
//! restart without keeping the list that taught it (PS-464).

use pigeon_crypto::identity_records::{
    AccountKeys,
    device_list::{StaleListOutcome, VerifiedDeviceList},
};
use pigeon_net::directory::RecordKind;

use super::{AcceptedList, StoredContact};
use crate::error::SdkError;

/// What an acceptance decided: the contact it makes and whether a record was
/// an equivocation.
pub(crate) struct Acceptance {
    /// The contact to store.
    pub(crate) contact: StoredContact,
    /// Set when a node served another record signed for the version already
    /// held and the contact learned a revocation from it anyway: the caller
    /// stores `contact` and then reports the equivocation (a fork that
    /// teaches nothing is an error from the acceptance instead).
    pub(crate) equivocation: Option<RecordKind>,
}

/// The list after the older list `bytes` was served for `held`: the held list
/// with the revocations `bytes` teaches, or `refused` when it teaches none.
pub(super) fn learn_from_older_list(
    held: &StoredContact,
    bytes: &[u8],
    keys: &AccountKeys,
    refused: SdkError,
) -> Result<AcceptedList, SdkError> {
    match VerifiedDeviceList::learn_from_stale(bytes, keys, &held.device_list)? {
        StaleListOutcome::Learned(list) => Ok(AcceptedList {
            list,
            bytes: held.device_list_bytes.clone(),
        }),
        StaleListOutcome::NothingNew | StaleListOutcome::NotStale => Err(refused),
    }
}

/// The list after the fork `bytes` (another list signed for the held version,
/// both signatures verified) was served for `held`: the held list with the
/// revocations the fork teaches. A fork that teaches nothing is the
/// equivocation `kind` itself, so a replayed fork reports it again and
/// changes nothing.
pub(super) fn learn_from_fork(
    held: &StoredContact,
    bytes: &[u8],
    keys: &AccountKeys,
    kind: RecordKind,
) -> Result<AcceptedList, SdkError> {
    learn_from_older_list(held, bytes, keys, SdkError::PeerEquivocation { kind })
}
