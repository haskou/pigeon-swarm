// SPDX-License-Identifier: AGPL-3.0-only
//! The caps of the queue, applied to the names (and to one length sum) the
//! caller already read. A full outbox refuses the new copy; it never drops an
//! older one, because the ratchet step of every queued copy is committed and
//! a drop would lose a message the user believes is on its way.
//!
//! The counts are of names only: the queued and the pending names, for a message copy the
//! names of the copies awaiting their acknowledgement, and for an
//! acknowledgement copy the queued and pending names against half the total cap (ADR 0021
//! section 2.6.2). A pending text holds the place of the copy it becomes, so it counts as one.
//! The bytes are a sum of stored value lengths over the queued and the pending range,
//! asked of the backend inside the commit transaction, so two opens of one
//! profile cannot drift past the cap.

use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_crypto::session::record::{SessionRecordAddress, StoredAddressKey};

use super::names::{NameRange, PENDING_PREFIX, QUEUED_PREFIX};
use crate::error::{OutboxError, StoreError};

/// Refuses when one more copy for `address` would pass the per-device, the
/// per-account or the total cap, in that order. `queued_names` is every name
/// of the queued range and of the pending range.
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
    let device_prefixes = [
        NameRange::queued_address(address).first,
        NameRange::pending_address(address).first,
    ];
    let account_prefixes = [
        format!("{QUEUED_PREFIX}{}.", key.account_part()),
        format!("{PENDING_PREFIX}{}.", key.account_part()),
    ];
    let under = |prefixes: &[String; 2]| {
        queued_names
            .iter()
            .filter(|name| prefixes.iter().any(|prefix| name.starts_with(prefix)))
            .count()
    };
    if under(&device_prefixes) >= settings.per_device() as usize {
        return Err(OutboxError::OutboxFull(CapKind::Device).into());
    }
    if under(&account_prefixes) >= settings.per_account() as usize {
        return Err(OutboxError::OutboxFull(CapKind::Account).into());
    }
    if queued_names.len() >= settings.total() as usize {
        return Err(OutboxError::OutboxFull(CapKind::Total).into());
    }
    Ok(())
}

/// Refuses a new message copy for `address` while the copies awaiting their
/// acknowledgement fill the per-account or the total awaiting cap, in that
/// order. `awaiting_names` is every name of the awaiting range.
///
/// # Errors
/// [`OutboxError::OutboxFull`]; [`OutboxError::AddressInvalid`] for an address
/// that is not canonical.
pub(super) fn check_awaiting(
    awaiting_names: &[String],
    address: &SessionRecordAddress,
    settings: &OutboxSettings,
) -> Result<(), StoreError> {
    let key = StoredAddressKey::parse(address.as_str()).ok_or(OutboxError::AddressInvalid)?;
    let account_prefix = NameRange::awaiting_account(key.account_part()).first;
    let of_account = awaiting_names
        .iter()
        .filter(|name| name.starts_with(&account_prefix))
        .count();
    if of_account >= settings.awaiting_per_account() as usize {
        return Err(OutboxError::OutboxFull(CapKind::AwaitingAccount).into());
    }
    if awaiting_names.len() >= settings.awaiting_total() as usize {
        return Err(OutboxError::OutboxFull(CapKind::AwaitingTotal).into());
    }
    Ok(())
}

/// Refuses an acknowledgement copy once the queued and pending copies reach the
/// acknowledgement share of the total cap, so the acknowledgements that
/// received texts make due never take the room of the user's own sends.
/// `queued_names` is every name of the queued range and of the pending range.
///
/// # Errors
/// [`OutboxError::OutboxFull`] with [`CapKind::AcknowledgementShare`].
pub(super) fn check_acknowledgement_share(
    queued_names: &[String],
    settings: &OutboxSettings,
) -> Result<(), StoreError> {
    if queued_names.len() >= settings.acknowledgement_share() as usize {
        return Err(OutboxError::OutboxFull(CapKind::AcknowledgementShare).into());
    }
    Ok(())
}

/// Refuses when `queued_bytes`, the stored lengths already queued or pending, plus the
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
