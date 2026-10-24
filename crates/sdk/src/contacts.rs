// SPDX-License-Identifier: AGPL-3.0-only
//! A stored contact: the key an account is pinned to and the signed
//! `IdentityDoc` and `DeviceList` the profile last accepted for it (spec
//! section 3.1, ADR 0014 section 2.9, PS-446).
//!
//! Three rules keep the version floor of [`crate::peer`] across restarts:
//!
//! - **Verified on load.** What the store returns is bytes. [`StoredContact`]
//!   is built from them only by verifying both records again, the
//!   `IdentityDoc` against the account and the pinned key, the `DeviceList`
//!   under the keys of that `IdentityDoc`. The versions come from the verified
//!   records, never from the stored numbers; a stored number that disagrees
//!   means the record was edited.
//! - **Accepted by the same rules `resolve_peer` applies.** `accept` takes
//!   bytes a node served and decides against the stored contact: older is
//!   refused, the same bytes again are accepted, other bytes at the stored
//!   version are an equivocation (when both signatures verify), newer replace
//!   the stored record. The `DeviceList` is joined to the stored list as
//!   `VerifiedDeviceList::verify` does.
//! - **Pinned from the first record.** The first `IdentityDoc` accepted for an
//!   account pins its ML-DSA-65 key; every later one must carry the same key.
//!
//! Known limit, PS-446 follow-up: only the bytes of the last accepted
//! `DeviceList` are stored, so a revocation that was learned from an older list
//! and joined into the held list (ADR 0011 section 2.6 points 4 and 6) lasts
//! until the next restart, not beyond it, unless the newest list carries it too.

use std::fmt;

use pigeon_crypto::{
    account::AccountId,
    error::RecordError,
    identity_pq::IdentityPqPublicKey,
    identity_records::{
        AccountKeys, device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc,
    },
};
use pigeon_net::directory::RecordKind;
use pigeon_store::{
    contacts::{ContactRecord, SignedRecord},
    error::StoreError,
};

use crate::{
    error::SdkError,
    peer::{HeldDeviceList, HeldIdentityDoc, PeerPins},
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

    /// The `DeviceList` last accepted, verified, with the revocations joined
    /// into it.
    #[must_use]
    pub const fn device_list(&self) -> &VerifiedDeviceList {
        &self.device_list
    }

    /// The pins to hand to `resolve_peer`: the pinned key and the two held
    /// records, each with the version of its verified bytes.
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
    /// [`SdkError::PeerRecord`] when a record does not verify;
    /// [`SdkError::Store`] with `ContactMalformed` when a stored version is not
    /// the version of its record.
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
        let device_list =
            VerifiedDeviceList::verify(record.device_list().bytes(), identity_doc.keys(), None)?;
        if identity_doc.version() != record.identity_doc().version()
            || device_list.version() != record.device_list().version()
        {
            return Err(StoreError::ContactMalformed.into());
        }
        Ok(Self {
            account_id: *account_id,
            identity_pq,
            identity_doc,
            identity_doc_bytes: record.identity_doc().bytes().to_vec(),
            device_list,
            device_list_bytes: record.device_list().bytes().to_vec(),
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
        ))
    }
}

/// Decides whether the records a node served are accepted for the contact
/// `held` (`None`: a first sight), and returns the contact they make.
///
/// # Errors
///
/// [`SdkError::PeerRecord`] when a record does not verify (wrong account, bad
/// signature, a pinned key that changed, or a version older than the held
/// one); [`SdkError::PeerEquivocation`] when a record other than the held one
/// is signed for the held version.
pub(crate) fn accept(
    held: Option<&StoredContact>,
    account_id: &AccountId,
    identity_doc_bytes: &[u8],
    device_list_bytes: &[u8],
) -> Result<StoredContact, SdkError> {
    let identity_doc = accept_identity_doc(held, account_id, identity_doc_bytes)?;
    let device_list = accept_device_list(held, identity_doc.keys(), device_list_bytes)?;
    Ok(StoredContact {
        account_id: *account_id,
        identity_pq: identity_doc.keys().identity_pq_public_key().clone(),
        identity_doc,
        identity_doc_bytes: identity_doc_bytes.to_vec(),
        device_list,
        device_list_bytes: device_list_bytes.to_vec(),
    })
}

/// The same rule as `resolve_peer` applies to a served `IdentityDoc`.
fn accept_identity_doc(
    held: Option<&StoredContact>,
    account_id: &AccountId,
    bytes: &[u8],
) -> Result<VerifiedIdentityDoc, SdkError> {
    let pinned = held.map(|contact| &contact.identity_pq);
    let verify =
        |known_version| VerifiedIdentityDoc::verify(bytes, account_id, pinned, known_version);
    let Some(held) = held else {
        return Ok(verify(None)?);
    };
    match verify(Some(held.identity_doc.version())) {
        Err(RecordError::NotNewer { received, known }) if received == known => {
            let signed_again = verify(None)?;
            same_bytes_or_equivocation(bytes, &held.identity_doc_bytes, RecordKind::IdentityDoc)?;
            Ok(signed_again)
        }
        other => Ok(other?),
    }
}

/// The same rule as `resolve_peer` applies to a served `DeviceList`.
fn accept_device_list(
    held: Option<&StoredContact>,
    keys: &AccountKeys,
    bytes: &[u8],
) -> Result<VerifiedDeviceList, SdkError> {
    let Some(held) = held else {
        return Ok(VerifiedDeviceList::verify(bytes, keys, None)?);
    };
    match VerifiedDeviceList::verify(bytes, keys, Some(&held.device_list)) {
        Err(RecordError::NotNewer { received, known }) if received == known => {
            VerifiedDeviceList::verify(bytes, keys, None)?;
            same_bytes_or_equivocation(bytes, &held.device_list_bytes, RecordKind::DeviceList)?;
            Ok(held.device_list.clone())
        }
        other => Ok(other?),
    }
}

/// A record at the held version must be the held record.
fn same_bytes_or_equivocation(
    served: &[u8],
    held: &[u8],
    kind: RecordKind,
) -> Result<(), SdkError> {
    if served == held {
        Ok(())
    } else {
        Err(SdkError::PeerEquivocation { kind })
    }
}
