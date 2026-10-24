// SPDX-License-Identifier: AGPL-3.0-only
//! A stored contact: the key an account is pinned to and the signed
//! `IdentityDoc` and `DeviceList` the profile last accepted for it (spec
//! section 3.1, ADR 0014 section 2.9, PS-446).
//!
//! Four rules keep the version floor of [`crate::peer`] across restarts:
//!
//! - **Verified on load.** What the store returns is bytes. [`StoredContact`]
//!   is built from them only by verifying both records again, the
//!   `IdentityDoc` against the account and the pinned key, the `DeviceList`
//!   under the keys of that `IdentityDoc`. The versions come from the verified
//!   records, never from the stored numbers; a stored number that disagrees
//!   means the record was edited.
//! - **Accepted by the same rules `resolve_peer` applies** (the very functions,
//!   not a copy: `peer::verify_identity_doc` and `peer::verify_device_list`). `accept` takes
//!   bytes a node served and decides against the stored contact: older is
//!   refused (see the fourth rule for what an older `DeviceList` still
//!   teaches), the same bytes again are accepted, other bytes at the stored
//!   version are an equivocation (when both signatures verify), newer replace
//!   the stored record. The `DeviceList` is joined to the stored list as
//!   `VerifiedDeviceList::verify` does.
//! - **Pinned from the first record.** The first `IdentityDoc` accepted for an
//!   account pins its ML-DSA-65 key; every later one must carry the same key.
//!
//! - **Revocations outlive the list that carried them** (PS-449). A newest list
//!   may omit a revocation an older one published (ADR 0011 section 2.6 points
//!   4 and 6), and the joined list holds it only in memory. So the contact also
//!   stores the signed bytes of every older `DeviceList` that still teaches a
//!   revocation the newest bytes do not carry (its **stale lists**), in the
//!   order they were learned. Loading verifies the newest list and then learns
//!   each stale list again with `VerifiedDeviceList::learn_from_stale`, which
//!   checks both signatures; nothing read from disk is trusted unverified, and
//!   a stale list that teaches nothing, or does not verify, makes the record
//!   unreadable. `accept` runs the same step for a served list older than the
//!   stored one: a list that teaches a revocation is stored as a stale list and
//!   the contact keeps its newest list; one that teaches nothing is refused as
//!   before. A newer list drops the stale lists its own bytes now carry and
//!   keeps the rest, together with the list it replaces when that one still
//!   teaches something. The number of stale lists is capped
//!   ([`pigeon_store::contacts::MAX_STALE_DEVICE_LISTS`]); a record that would
//!   need one more is refused, never stored with a revocation forgotten.
//!
//! A reloaded list carries the same revocations as the list in memory had; the
//! listed (active) devices come from the newest bytes alone, as before.

use std::fmt;

use pigeon_crypto::{
    account::AccountId,
    error::RecordError,
    identity_pq::IdentityPqPublicKey,
    identity_records::{
        AccountKeys,
        device_list::{StaleListOutcome, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
};
use pigeon_store::{
    contacts::{ContactRecord, SignedRecord},
    error::StoreError,
};

use crate::{
    error::SdkError,
    peer::{HeldDeviceList, HeldIdentityDoc, PeerPins, verify_device_list, verify_identity_doc},
};

/// A contact whose records were verified: public data.
#[derive(Clone)]
pub struct StoredContact {
    account_id: AccountId,
    identity_pq: IdentityPqPublicKey,
    identity_doc: VerifiedIdentityDoc,
    identity_doc_bytes: Vec<u8>,
    device_list: VerifiedDeviceList,
    device_list_bytes: Vec<u8>,
    stale_device_lists: Vec<Vec<u8>>,
}

impl fmt::Debug for StoredContact {
    /// The versions only: the keys and the bytes are public but long.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredContact")
            .field("identity_doc_version", &self.identity_doc.version())
            .field("device_list_version", &self.device_list.version())
            .finish_non_exhaustive()
    }
}

impl StoredContact {
    /// The account.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The ML-DSA-65 identity key the account is pinned to.
    #[must_use]
    pub const fn identity_pq(&self) -> &IdentityPqPublicKey {
        &self.identity_pq
    }

    /// The `IdentityDoc` last accepted, verified.
    #[must_use]
    pub const fn identity_doc(&self) -> &VerifiedIdentityDoc {
        &self.identity_doc
    }

    /// The `DeviceList` last accepted, verified, with the revocations joined
    /// into it.
    #[must_use]
    pub const fn device_list(&self) -> &VerifiedDeviceList {
        &self.device_list
    }

    /// The older `DeviceList` bytes that taught this contact a revocation the
    /// newest list does not carry, in the order they are learned again on
    /// load: public data.
    #[must_use]
    pub fn stale_device_lists(&self) -> &[Vec<u8>] {
        &self.stale_device_lists
    }

    /// The pins to hand to `resolve_peer`: the pinned key and the two held
    /// records, each with the version of its verified bytes. **Always pass
    /// these when resolving a stored contact**: they carry the revocations
    /// the contact learned, so a device it holds as revoked is never selected.
    #[must_use]
    pub fn pins(&self) -> PeerPins<'_> {
        PeerPins {
            identity_pq: Some(&self.identity_pq),
            identity_doc: Some(HeldIdentityDoc::new(
                self.identity_doc.version(),
                &self.identity_doc_bytes,
            )),
            device_list: Some(HeldDeviceList::new(
                &self.device_list,
                &self.device_list_bytes,
            )),
        }
    }

    /// Rebuilds a contact from what the store holds by verifying both records
    /// again (see the module documentation).
    ///
    /// # Errors
    ///
    /// [`SdkError::PeerRecord`] when a record, or a stale list, does not
    /// verify; [`SdkError::Store`] with `ContactMalformed` when a stored
    /// version is not the version of its record or a stale list teaches
    /// nothing.
    pub(crate) fn from_record(
        account_id: &AccountId,
        record: &ContactRecord,
    ) -> Result<Self, SdkError> {
        let identity_pq = record.identity_pq().clone();
        let identity_doc = VerifiedIdentityDoc::verify(
            record.identity_doc().bytes(),
            account_id,
            Some(&identity_pq),
            None,
        )?;
        let newest =
            VerifiedDeviceList::verify(record.device_list().bytes(), identity_doc.keys(), None)?;
        if identity_doc.version() != record.identity_doc().version()
            || newest.version() != record.device_list().version()
        {
            return Err(StoreError::ContactMalformed.into());
        }
        let device_list = learn_again(newest, identity_doc.keys(), record.stale_device_lists())?;
        Ok(Self {
            account_id: *account_id,
            identity_pq,
            identity_doc,
            identity_doc_bytes: record.identity_doc().bytes().to_vec(),
            device_list,
            device_list_bytes: record.device_list().bytes().to_vec(),
            stale_device_lists: record.stale_device_lists().to_vec(),
        })
    }

    /// What the store keeps for this contact, with the versions of the
    /// verified records.
    ///
    /// # Errors
    ///
    /// [`SdkError::Store`] with `ContactMalformed` for bytes the store cannot
    /// hold (empty, or over its cap); verified records cannot be either.
    pub(crate) fn to_record(&self) -> Result<ContactRecord, SdkError> {
        Ok(ContactRecord::new(
            self.identity_pq.clone(),
            SignedRecord::new(self.identity_doc.version(), self.identity_doc_bytes.clone())?,
            SignedRecord::new(self.device_list.version(), self.device_list_bytes.clone())?,
        )
        .with_stale_device_lists(self.stale_device_lists.clone())?)
    }
}

/// The list the contact holds after it learns `stale_lists` again, in order,
/// on top of its newest list `newest`. Each one must teach a revocation the
/// ones before it do not: the encoder below never stores another kind.
fn learn_again(
    newest: VerifiedDeviceList,
    keys: &AccountKeys,
    stale_lists: &[Vec<u8>],
) -> Result<VerifiedDeviceList, SdkError> {
    let mut list = newest;
    for bytes in stale_lists {
        match VerifiedDeviceList::learn_from_stale(bytes, keys, &list)? {
            StaleListOutcome::Learned(learned) => list = learned,
            StaleListOutcome::NothingNew | StaleListOutcome::NotStale => {
                return Err(StoreError::ContactMalformed.into());
            }
        }
    }
    Ok(list)
}

/// The `candidates`, in order, that each teach a revocation `newest` and the
/// candidates kept before them do not: what a contact must store to hold the
/// same revocations after a restart.
///
/// # Errors
///
/// [`SdkError::PeerRecord`] when a candidate that teaches something does not
/// verify; `ContactMalformed` for a candidate newer than `newest`, which no
/// caller passes. Nothing is dropped to fit the cap: more than
/// [`pigeon_store::contacts::MAX_STALE_DEVICE_LISTS`] lists are refused where
/// the contact becomes a record (`ContactStaleListsFull`), because dropping
/// one would forget a revocation. The candidates are at most the held stale
/// lists and one more, so the work here is bounded by the cap.
fn stale_lists_to_keep<'candidate>(
    newest: VerifiedDeviceList,
    keys: &AccountKeys,
    candidates: impl IntoIterator<Item = &'candidate [u8]>,
) -> Result<Vec<Vec<u8>>, SdkError> {
    let mut list = newest;
    let mut kept: Vec<Vec<u8>> = Vec::new();
    for bytes in candidates {
        match VerifiedDeviceList::learn_from_stale(bytes, keys, &list)? {
            StaleListOutcome::Learned(learned) => {
                list = learned;
                kept.push(bytes.to_vec());
            }
            StaleListOutcome::NothingNew => {}
            StaleListOutcome::NotStale => return Err(StoreError::ContactMalformed.into()),
        }
    }
    Ok(kept)
}

/// The device list a contact holds after an acceptance: the list itself, the
/// bytes it is stored with, and the stale lists that keep its revocations.
struct AcceptedList {
    list: VerifiedDeviceList,
    bytes: Vec<u8>,
    stale_device_lists: Vec<Vec<u8>>,
}

/// Decides whether the records a node served are accepted for the contact
/// `held` (`None`: a first sight), and returns the contact they make.
///
/// A `DeviceList` older than the held one is not simply refused: when it is
/// signed by the account and revokes something the contact does not have
/// revoked, the contact learns that revocation and keeps the list as a stale
/// list (see the module documentation). The contact keeps its newest list and
/// version.
///
/// # Errors
///
/// [`SdkError::PeerRecord`] when a record does not verify (wrong account, bad
/// signature, a pinned key that changed, or a version older than the held
/// one, for a `DeviceList` only when it teaches no revocation);
/// [`SdkError::PeerEquivocation`] when a record other than the held one is
/// signed for the held version. The contact may need more stale lists than
/// the store keeps: that is refused where it becomes a record
/// (`StoreError::ContactStaleListsFull`, see [`StoredContact::to_record`]).
pub(crate) fn accept(
    held: Option<&StoredContact>,
    account_id: &AccountId,
    identity_doc_bytes: &[u8],
    device_list_bytes: &[u8],
) -> Result<StoredContact, SdkError> {
    // The one copy of the version rules is the one `resolve_peer` applies.
    let pins = held.map(StoredContact::pins).unwrap_or_default();
    let identity_doc = verify_identity_doc(
        identity_doc_bytes,
        account_id,
        pins.identity_pq,
        pins.identity_doc,
    )?;
    let keys = identity_doc.keys();
    let accepted = match (
        verify_device_list(device_list_bytes, keys, pins.device_list),
        held,
    ) {
        (Ok(joined), _) => after_newer_list(held, joined, device_list_bytes, keys)?,
        (Err(SdkError::PeerRecord(RecordError::NotNewer { received, known })), Some(held))
            if received < known =>
        {
            let refused = SdkError::PeerRecord(RecordError::NotNewer { received, known });
            learn_from_older_list(held, device_list_bytes, keys, refused)?
        }
        (Err(refused), _) => return Err(refused),
    };
    Ok(StoredContact {
        account_id: *account_id,
        identity_pq: keys.identity_pq_public_key().clone(),
        identity_doc,
        identity_doc_bytes: identity_doc_bytes.to_vec(),
        device_list: accepted.list,
        device_list_bytes: accepted.bytes,
        stale_device_lists: accepted.stale_device_lists,
    })
}

/// The list after `joined` (a list at or above the held version, joined to
/// the held one) was accepted from `bytes`. The held newest list, when it is
/// replaced, and the stale lists are kept as far as they still teach a
/// revocation `bytes` does not carry.
fn after_newer_list(
    held: Option<&StoredContact>,
    joined: VerifiedDeviceList,
    bytes: &[u8],
    keys: &AccountKeys,
) -> Result<AcceptedList, SdkError> {
    let stale_device_lists = match held {
        None => Vec::new(),
        Some(held) if held.device_list_bytes == bytes => held.stale_device_lists.clone(),
        Some(held) => {
            let replaced = std::iter::once(held.device_list_bytes.as_slice());
            let stale = held.stale_device_lists.iter().map(Vec::as_slice);
            let newest = VerifiedDeviceList::verify(bytes, keys, None)?;
            stale_lists_to_keep(newest, keys, replaced.chain(stale))?
        }
    };
    Ok(AcceptedList {
        list: joined,
        bytes: bytes.to_vec(),
        stale_device_lists,
    })
}

/// The list after the older list `bytes` was served for `held`: the held list
/// with the revocations `bytes` teaches, or `refused` when it teaches none.
fn learn_from_older_list(
    held: &StoredContact,
    bytes: &[u8],
    keys: &AccountKeys,
    refused: SdkError,
) -> Result<AcceptedList, SdkError> {
    match VerifiedDeviceList::learn_from_stale(bytes, keys, &held.device_list)? {
        StaleListOutcome::Learned(list) => {
            let newest = VerifiedDeviceList::verify(&held.device_list_bytes, keys, None)?;
            let stale = held.stale_device_lists.iter().map(Vec::as_slice);
            let stale_device_lists =
                stale_lists_to_keep(newest, keys, stale.chain(std::iter::once(bytes)))?;
            Ok(AcceptedList {
                list,
                bytes: held.device_list_bytes.clone(),
                stale_device_lists,
            })
        }
        StaleListOutcome::NothingNew | StaleListOutcome::NotStale => Err(refused),
    }
}
