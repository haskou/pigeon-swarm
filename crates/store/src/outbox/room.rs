// SPDX-License-Identifier: AGPL-3.0-only
//! The caps of the queue, applied to the names (and to one length sum) the
//! caller already read. A full outbox refuses the new copy; it never drops an
//! older one, because the ratchet step of every queued copy is committed and
//! a drop would lose a message the user believes is on its way.
//!
//! The counts are of queued names only. The bytes are a sum of stored value
//! lengths over the queued range, asked of the backend inside the commit
//! transaction, so two opens of one profile cannot drift past the cap.

use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_crypto::session::record::{SessionRecordAddress, StoredAddressKey};

use super::names::{NameRange, QUEUED_PREFIX};
use crate::error::{OutboxError, StoreError};

/// Refuses when one more copy for `address` would pass the per-device, the
/// per-account or the total cap, in that order. `queued_names` is every name
/// of the queued range.
///
/// # Errors
/// [`OutboxError::OutboxFull`]; [`OutboxError::AddressInvalid`] for an address
/// that is not canonical.
pub(super) fn check_counts(
    queued_names: &[String],
    address: &SessionRecordAddress,
    settings: &OutboxSettings,
) -> Result<(), StoreError> {
    let key = StoredAddressKey::parse(address.as_str()).ok_or(OutboxError::AddressInvalid)?;
    let device_prefix = NameRange::queued_address(address).first;
    let account_prefix = format!("{QUEUED_PREFIX}{}.", key.account_part());
    let under = |prefix: &str| {
        queued_names
            .iter()
            .filter(|name| name.starts_with(prefix))
            .count()
    };
    if under(&device_prefix) >= settings.per_device() as usize {
        return Err(OutboxError::OutboxFull(CapKind::Device).into());
    }
    if under(&account_prefix) >= settings.per_account() as usize {
        return Err(OutboxError::OutboxFull(CapKind::Account).into());
    }
    if queued_names.len() >= settings.total() as usize {
        return Err(OutboxError::OutboxFull(CapKind::Total).into());
    }
    Ok(())
}

/// Refuses when `queued_bytes`, the stored lengths already queued, plus the
/// `incoming` value would pass the byte cap.
///
/// # Errors
/// [`OutboxError::OutboxFull`] with [`CapKind::Bytes`].
pub(super) fn check_bytes(
    queued_bytes: u64,
    incoming: usize,
    settings: &OutboxSettings,
) -> Result<(), StoreError> {
    let after = queued_bytes.saturating_add(incoming as u64);
    if after > settings.bytes() {
        Err(OutboxError::OutboxFull(CapKind::Bytes).into())
    } else {
        Ok(())
    }
}
