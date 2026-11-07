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
//! - **Revocations outlive the list that carried them** (PS-449, PS-464). A
//!   newest list may omit a revocation an older one published (ADR 0011
//!   section 2.6, merge list, points 4 and 6), and the joined list holds it only in
//!   memory. So the contact keeps the newest signed `DeviceList` **and a
//!   never-shrinking set of revoked `(device id, device key)` entries** learned
//!   from it and from older or forked lists (user decision 2026-10-24). After
//!   each acceptance the set is the full revoked set of the joined list, so it
//!   is always a superset of the set before; the store refuses a replacement
//!   that drops a key and a set over its cap
//!   ([`pigeon_store::contacts::MAX_REVOKED_KEYS`], equal to the tombstone cap
//!   of ADR 0011) is refused whole. Loading verifies the newest list and then
//!   applies the stored set as tombstones; the private module `revoked` says who
//!   writes the set and why reading it back without a signature is trusted.
//!   `accept` learns from a served list older than the stored one, or a fork of
//!   it, with `VerifiedDeviceList::learn_from_stale`, which checks both
//!   signatures before any key enters the set; one that teaches nothing is
//!   refused as before and writes nothing. A contact written by PS-449 (format
//!   2: older signed lists) is migrated on its first load: the lists are
//!   verified, their revocations written as the set, the lists dropped.
//!
//! The listed (active) devices come from the newest bytes alone.

mod fork;
mod revoked;

use std::fmt;

use pigeon_crypto::{
    account::AccountId,
    error::RecordError,
    identity_pq::IdentityPqPublicKey,
    identity_records::{
        AccountKeys, device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc,
    },
};
use pigeon_store::{
    contacts::{ContactRecord, SignedRecord},
    error::StoreError,
};

pub(crate) use self::fork::Acceptance;
use self::fork::{learn_from_fork, learn_from_older_list};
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

    /// The `DeviceList` last accepted, verified, with every revocation the
    /// contact holds joined into it.
    #[must_use]
    pub const fn device_list(&self) -> &VerifiedDeviceList {
        &self.device_list
    }

    /// The signed bytes of the `IdentityDoc` last accepted: public data.
    pub(crate) fn identity_doc_bytes(&self) -> &[u8] {
        &self.identity_doc_bytes
    }

    /// The signed bytes of the newest `DeviceList` last accepted: public data.
    pub(crate) fn device_list_bytes(&self) -> &[u8] {
        &self.device_list_bytes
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
    /// [`SdkError::PeerRecord`] when a record, or a legacy stale list, does not
    /// verify; [`SdkError::Store`] with `ContactMalformed` when a stored
    /// version is not the version of its record or a legacy stale list teaches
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
        let with_set = revoked::with_stored_set(newest, record.revoked_keys())?;
        let device_list = revoked::learn_legacy_lists(
            with_set,
            identity_doc.keys(),
            record.legacy_stale_device_lists(),
        )?;
        Ok(Self {
            account_id: *account_id,
            identity_pq,
            identity_doc,
            identity_doc_bytes: record.identity_doc().bytes().to_vec(),
            device_list,
            device_list_bytes: record.device_list().bytes().to_vec(),
        })
    }

    /// What the store keeps for this contact: the versions of the verified
    /// records and the full revoked set of the list the contact holds. It
    /// holds no legacy stale list, so a contact read from a format 2 record is
    /// migrated by storing this.
    ///
    /// The record is only returned if it **reads back**: the newest bytes
    /// verified again with the set applied (`revoked::ensure_rebuilds`). At the
    /// entry cap the joined list can hold more revoked keys than a newer list's
    /// own entries leave room for; such a record is refused here, before
    /// anything is written, so the held record stays readable.
    ///
    /// # Errors
    ///
    /// [`SdkError::PeerRecord`] with `DeviceListFull` when the record would not
    /// read back; [`SdkError::Store`] with `ContactMalformed` for bytes the
    /// store cannot hold (empty, or over its cap; verified records cannot be
    /// either), or `ContactRevokedKeysFull` for a set over the cap (a verified
    /// list cannot carry one, so nothing is trimmed and nothing is written).
    pub(crate) fn to_record(&self) -> Result<ContactRecord, SdkError> {
        let set = revoked::revoked_set(&self.device_list)?;
        revoked::ensure_rebuilds(&self.device_list_bytes, self.identity_doc.keys(), &set)?;
        Ok(ContactRecord::new(
            self.identity_pq.clone(),
            SignedRecord::new(self.identity_doc.version(), self.identity_doc_bytes.clone())?,
            SignedRecord::new(self.device_list.version(), self.device_list_bytes.clone())?,
        )
        .with_revoked_keys(set)?)
    }
}

/// Where the records an acceptance decides on come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// Served by a node: a record older than the held one is refused (ADR
    /// 0014 section 2.9), unless it teaches a revocation.
    Served,
    /// Attached by the sender to its first message (ADR 0011 section 2.6, "The
    /// first-message frame"). The sender's view can be older than the
    /// contact's, because another device of the account may have published
    /// since, so a record older than the held one is not a refusal: the held
    /// record stays, and what the older list revokes is learned as before. An
    /// older record is still verified, both signatures, before the held one
    /// stands in for it. A newer record is joined, the same bytes cost one verification, and a
    /// fork is reported.
    Attached,
}

/// The device list a contact holds after an acceptance: the list itself and
/// the bytes it is stored with.
struct AcceptedList {
    list: VerifiedDeviceList,
    bytes: Vec<u8>,
}

/// Decides whether the records a node served are accepted for the contact
/// `held` (`None`: a first sight), and returns the contact they make.
///
/// A `DeviceList` older than the held one is not simply refused: when it is
/// signed by the account and revokes something the contact does not have
/// revoked, the contact learns that revocation (see the module
/// documentation). The contact keeps its newest list and version. So does a
/// **fork**, another list signed for the held version (ADR 0011 section 2.6, merge list,
/// point 6.1): the contact learns its revocations, and the [`Acceptance`]
/// still says it was an equivocation, so the caller can store what was
/// learned and report it.
///
/// # Errors
///
/// [`SdkError::PeerRecord`] when a record does not verify (wrong account, bad
/// signature, a pinned key that changed, or a version older than the held
/// one, for a `DeviceList` only when it teaches no revocation);
/// [`SdkError::PeerEquivocation`] when a record other than the held one is
/// signed for the held version and, for a `DeviceList`, teaches no
/// revocation.
pub(crate) fn accept(
    held: Option<&StoredContact>,
    account_id: &AccountId,
    identity_doc_bytes: &[u8],
    device_list_bytes: &[u8],
) -> Result<Acceptance, SdkError> {
    accept_from(
        Source::Served,
        held,
        account_id,
        identity_doc_bytes,
        device_list_bytes,
    )
}

/// As [`accept`], for a `DeviceList` alone: the `IdentityDoc` is the one `held`
/// already holds, handed to the same rules again (the same bytes are accepted).
/// The `DeviceList` fetch of rule R3 asks a node for the list only.
///
/// # Errors
///
/// As [`accept`].
pub(crate) fn accept_served_list(
    held: &StoredContact,
    device_list_bytes: &[u8],
) -> Result<Acceptance, SdkError> {
    accept(
        Some(held),
        held.account_id(),
        held.identity_doc_bytes(),
        device_list_bytes,
    )
}

/// As [`accept`], for records from `source`.
///
/// # Errors
///
/// As [`accept`]; records attached by the sender are not refused for being
/// older than the held ones (see [`Source::Attached`]).
pub(crate) fn accept_from(
    source: Source,
    held: Option<&StoredContact>,
    account_id: &AccountId,
    identity_doc_bytes: &[u8],
    device_list_bytes: &[u8],
) -> Result<Acceptance, SdkError> {
    // The one copy of the version rules is the one `resolve_peer` applies.
    let pins = held.map(StoredContact::pins).unwrap_or_default();
    let identity_doc = verify_identity_doc(
        identity_doc_bytes,
        account_id,
        pins.identity_pq,
        pins.identity_doc,
    );
    let (identity_doc, identity_doc_bytes) = match (identity_doc, held) {
        (Ok(doc), _) => (doc, identity_doc_bytes.to_vec()),
        (Err(SdkError::PeerRecord(RecordError::NotNewer { received, known })), Some(held))
            if source == Source::Attached && received < known =>
        {
            // The version check runs before the signatures, so the attached
            // record has not been verified yet; every record of the frame
            // runs the full order (ADR 0011 section 2.6).
            VerifiedIdentityDoc::verify(identity_doc_bytes, account_id, pins.identity_pq, None)?;
            (held.identity_doc.clone(), held.identity_doc_bytes.clone())
        }
        (Err(refused), _) => return Err(refused),
    };
    let keys = identity_doc.keys();
    let (accepted, equivocation) = match (
        verify_device_list(device_list_bytes, keys, pins.device_list),
        held,
    ) {
        (Ok(joined), _) => (
            AcceptedList {
                list: joined,
                bytes: device_list_bytes.to_vec(),
            },
            None,
        ),
        (Err(SdkError::PeerRecord(RecordError::NotNewer { received, known })), Some(held))
            if received < known =>
        {
            let refused = SdkError::PeerRecord(RecordError::NotNewer { received, known });
            (
                older_list(source, held, device_list_bytes, keys, refused)?,
                None,
            )
        }
        (Err(SdkError::PeerEquivocation { kind }), Some(held)) => (
            learn_from_fork(held, device_list_bytes, keys, kind)?,
            Some(kind),
        ),
        (Err(refused), _) => return Err(refused),
    };
    let contact = StoredContact {
        account_id: *account_id,
        identity_pq: keys.identity_pq_public_key().clone(),
        identity_doc,
        identity_doc_bytes,
        device_list: accepted.list,
        device_list_bytes: accepted.bytes,
    };
    Ok(Acceptance {
        contact,
        equivocation,
    })
}

/// The list after a list older than the held one: what it teaches is learned;
/// when it teaches nothing, records served by a node are refused with `refused`
/// and records attached to a first message leave the held list as it is, once
/// their signatures verify.
fn older_list(
    source: Source,
    held: &StoredContact,
    bytes: &[u8],
    keys: &AccountKeys,
    refused: SdkError,
) -> Result<AcceptedList, SdkError> {
    match learn_from_older_list(held, bytes, keys, refused) {
        Err(SdkError::PeerRecord(RecordError::NotNewer { .. })) if source == Source::Attached => {
            // A list that teaches nothing returned before any signature was
            // checked: verify the attached one before the held one stands in.
            VerifiedDeviceList::verify(bytes, keys, None)?;
            Ok(AcceptedList {
                list: held.device_list.clone(),
                bytes: held.device_list_bytes.clone(),
            })
        }
        other => other,
    }
}
