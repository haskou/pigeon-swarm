// SPDX-License-Identifier: AGPL-3.0-only
//! The version floor of a record against the one a caller holds: the rule of
//! ADR 0014 section 2.9 for a served `IdentityDoc` ([`verify_identity_doc`])
//! and for a `DeviceList` ([`verify_device_list`]; spec section 3.1; ADR 0011
//! section 2.6).
//!
//! **Who may call it.** The contact rules do not call [`verify_device_list`]:
//! every received `DeviceList` of a contact goes to the stale step first
//! (`contacts::route`), because this floor refuses a list below the held
//! version before that step has taught its revocations (merge list, point
//! 6.1). The function stays for the one caller that holds a list outside a
//! contact, the linking flow of the new device (`linking/new_device`).
//! [`verify_identity_doc`] is the one function for the `IdentityDoc` rules,
//! used by the contact rules and by `resolve_peer` (without a held record).
//!
//! A node that serves an old signed `DeviceList` from before a revocation
//! would bring a revoked device back: the signatures of the old record are
//! good. So a served record must be **newer** than the held one. The one
//! exception is the same record again, which a refetch with no change
//! returns, and the rule is the one ADR 0014 section 2.9 gives the node:
//!
//! - older: refused ([`RecordError::NotNewer`]);
//! - equal version and byte-identical: accepted; it is verified again in full
//!   (account, both signatures, the PQ pin) and a `DeviceList` keeps the held
//!   list, with the revocations it learned from older and forked lists;
//! - equal version, other bytes: refused. When both signatures verify it is
//!   two records signed for one version, [`SdkError::PeerEquivocation`]; when
//!   they do not, the signature error, because an unsigned record proves
//!   nothing about the account.
//!
//! The equivocation is the answer of [`verify_device_list`] for a fork. A
//! contact does not get it from here: its fork goes to the stale step, which
//! stores what the fork teaches and reports [`SdkError::PeerEquivocation`] only
//! when it taught something, after both signatures (ADR 0011 section 2.6, merge
//! list, point 6.1).

use pigeon_crypto::{
    account::AccountId,
    error::RecordError,
    identity_pq::IdentityPqPublicKey,
    identity_records::{
        AccountKeys, device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc,
    },
};
use pigeon_net::directory::RecordKind;

use crate::error::SdkError;

/// The `IdentityDoc` a stored contact holds: its version and the signed bytes
/// it was accepted from. The bytes are public data.
#[derive(Debug, Clone, Copy)]
pub struct HeldIdentityDoc<'held> {
    version: u64,
    bytes: &'held [u8],
}

impl<'held> HeldIdentityDoc<'held> {
    /// The record accepted at `version` from `bytes`.
    #[must_use]
    pub const fn new(version: u64, bytes: &'held [u8]) -> Self {
        Self { version, bytes }
    }
}

/// The `DeviceList` a stored contact holds: the verified list, with every
/// revocation learned so far, and the signed bytes of the last record it was
/// accepted from. The bytes are public data.
#[derive(Debug, Clone, Copy)]
pub struct HeldDeviceList<'held> {
    list: &'held VerifiedDeviceList,
    bytes: &'held [u8],
}

impl<'held> HeldDeviceList<'held> {
    /// The verified `list`, last accepted from `bytes`.
    #[must_use]
    pub const fn new(list: &'held VerifiedDeviceList, bytes: &'held [u8]) -> Self {
        Self { list, bytes }
    }
}

/// Verifies a served `IdentityDoc` against the one held, if any.
pub(crate) fn verify_identity_doc(
    bytes: &[u8],
    account_id: &AccountId,
    pinned_pq: Option<&IdentityPqPublicKey>,
    held: Option<HeldIdentityDoc<'_>>,
) -> Result<VerifiedIdentityDoc, SdkError> {
    let verify =
        |known_version| VerifiedIdentityDoc::verify(bytes, account_id, pinned_pq, known_version);
    let Some(held) = held else {
        return Ok(verify(None)?);
    };
    match verify(Some(held.version)) {
        Err(RecordError::NotNewer { received, known }) if received == known => {
            let signed_again = verify(None)?;
            same_bytes_or_equivocation(bytes, held.bytes, RecordKind::IdentityDoc)?;
            Ok(signed_again)
        }
        other => Ok(other?),
    }
}

/// Verifies a served `DeviceList` against the one held, if any.
pub(crate) fn verify_device_list(
    bytes: &[u8],
    keys: &AccountKeys,
    held: Option<HeldDeviceList<'_>>,
) -> Result<VerifiedDeviceList, SdkError> {
    let Some(held) = held else {
        return Ok(VerifiedDeviceList::verify(bytes, keys, None)?);
    };
    match VerifiedDeviceList::verify(bytes, keys, Some(held.list)) {
        Err(RecordError::NotNewer { received, known }) if received == known => {
            VerifiedDeviceList::verify(bytes, keys, None)?;
            same_bytes_or_equivocation(bytes, held.bytes, RecordKind::DeviceList)?;
            Ok(held.list.clone())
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
