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
//! An unsent text counts as one against the per-account and the total cap, for every later store,
//! copy and keep, but never against the per-device cap, for it has no device yet, and never in the
//! acknowledgement share. Unsent texts alone take at most half of each cap they count in, because
//! nothing ends them by age.
//! The bytes are a sum of stored value lengths over the queued, the pending and the unsent range,
//! asked of the backend inside the commit transaction, so two opens of one
//! profile cannot drift past the cap.

use pigeon_core::outbox::settings::{CapKind, OutboxSettings};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::session::record::{SessionRecordAddress, StoredAddressKey};

use super::names::{NameRange, PENDING_PREFIX, QUEUED_PREFIX, UNSENT_PREFIX};
use crate::error::{OutboxError, StoreError};

/// Refuses when one more copy for `address` would pass the per-device, the
/// per-account or the total cap, in that order. `queued_names` is every name
/// of the queued range and of the pending range, `unsent_names` every name of the unsent range.
///
/// # Errors
/// [`OutboxError::OutboxFull`]; [`OutboxError::AddressInvalid`] for an address
/// that is not canonical.
pub(super) fn check_counts(
    queued_names: &[String],
    unsent_names: &[String],
    address: &SessionRecordAddress,
    settings: &OutboxSettings,
) -> Result<(), StoreError> {
    let key = StoredAddressKey::parse(address.as_str()).ok_or(OutboxError::AddressInvalid)?;
    let device_prefixes = [
        NameRange::queued_address(address).first,
        NameRange::pending_address(address).first,
    ];
    if under(queued_names, &device_prefixes) >= settings.per_device() as usize {
        return Err(OutboxError::OutboxFull(CapKind::Device).into());
    }
    let account = key.account_part();
    let of_account = copies_of(queued_names, account) + unsent_of(unsent_names, account);
    if of_account >= settings.per_account() as usize {
        return Err(OutboxError::OutboxFull(CapKind::Account).into());
    }
    if queued_names.len() + unsent_names.len() >= settings.total() as usize {
        return Err(OutboxError::OutboxFull(CapKind::Total).into());
    }
    Ok(())
}

/// Refuses when one more unsent text of `account` would pass the per-account or the total cap,
/// alone (the half that unsent texts may take) or together with the copies, in that order.
/// `queued_names` and `unsent_names` are those of [`check_counts`].
///
/// # Errors
/// [`OutboxError::OutboxFull`] with [`CapKind::Account`] or [`CapKind::Total`].
pub(super) fn check_unsent_counts(
    queued_names: &[String],
    unsent_names: &[String],
    account: &AccountId,
    settings: &OutboxSettings,
) -> Result<(), StoreError> {
    let account = StoredAddressKey::account_part_of(account);
    let unsent_of_account = unsent_of(unsent_names, &account);
    let of_account = unsent_of_account + copies_of(queued_names, &account);
    if unsent_of_account >= settings.unsent_per_account() as usize
        || of_account >= settings.per_account() as usize
    {
        return Err(OutboxError::OutboxFull(CapKind::Account).into());
    }
    let total = unsent_names.len() + queued_names.len();
    if unsent_names.len() >= settings.unsent_total() as usize || total >= settings.total() as usize
    {
        return Err(OutboxError::OutboxFull(CapKind::Total).into());
    }
    Ok(())
}

/// How many of `names` start with one of `prefixes`.
fn under(names: &[String], prefixes: &[String]) -> usize {
    names
        .iter()
        .filter(|name| prefixes.iter().any(|prefix| name.starts_with(prefix)))
        .count()
}

/// How many queued copies and pending texts of `queued_names` go to the account of
/// `account_part`.
fn copies_of(queued_names: &[String], account_part: &str) -> usize {
    under(
        queued_names,
        &[QUEUED_PREFIX, PENDING_PREFIX].map(|prefix| format!("{prefix}{account_part}.")),
    )
}

/// How many unsent texts of `unsent_names` go to the account of `account_part`.
fn unsent_of(unsent_names: &[String], account_part: &str) -> usize {
    under(unsent_names, &[format!("{UNSENT_PREFIX}{account_part}.")])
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

/// Refuses when `counted_bytes`, the stored lengths already queued, pending or unsent, plus the
/// `incoming` value would pass the byte cap.
///
/// # Errors
/// [`OutboxError::OutboxFull`] with [`CapKind::Bytes`].
pub(super) fn check_bytes(
    counted_bytes: u64,
    incoming: usize,
    settings: &OutboxSettings,
) -> Result<(), StoreError> {
    within(counted_bytes, incoming, settings.bytes())
}

/// Refuses when `unsent_bytes`, the stored lengths of the unsent texts, plus the `incoming` value
/// would pass the half of the byte cap that unsent texts may take.
///
/// # Errors
/// [`OutboxError::OutboxFull`] with [`CapKind::Bytes`].
pub(super) fn check_unsent_bytes(
    unsent_bytes: u64,
    incoming: usize,
    settings: &OutboxSettings,
) -> Result<(), StoreError> {
    within(unsent_bytes, incoming, settings.unsent_bytes())
}

/// Refuses when `incoming` more bytes beside `held` would pass `cap`.
fn within(held: u64, incoming: usize, cap: u64) -> Result<(), StoreError> {
    if held.saturating_add(incoming as u64) > cap {
        Err(OutboxError::OutboxFull(CapKind::Bytes).into())
    } else {
        Ok(())
    }
}
