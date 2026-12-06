// SPDX-License-Identifier: AGPL-3.0-only
//! The record names of the outbox, computed from typed parts and compared,
//! never parsed into a send target.
//!
//! A queued copy is `outbox.q.v1.<session address>.<sequence>.<message id>`, a
//! copy awaiting its acknowledgement `outbox.s.v1.<session address>.<message
//! id>` and a finished record `outbox.t.v1.<session address>.<message id>`: the
//! address
//! exactly as `SessionRecordAddress::as_str` writes it, the sequence as 16
//! lower-case hex digits (so name order is number order) and the id as 32
//! lower-case hex digits. The `.` after the address is part of every range:
//! the address of device id 1 is a text prefix of the address of id 12. A range
//! ends where its last `.` is replaced by `/`, the next byte, so it holds
//! exactly the names that start with it.

use pigeon_core::outbox::MessageId;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::hex;
use pigeon_crypto::session::record::{
    SessionRecordAddress, SessionRecordKeyPrefix, StoredAddressKey,
};
use pigeon_proto::identity_records::MAX_DEVICE_ID;

use crate::database::range_of_prefix;
use crate::record_hex::unhex;

/// Every name of the outbox starts with it; the generic writers and deleters
/// refuse it.
///
/// A generic writer that could store `outbox.q.v1.…` could queue chosen bytes for
/// a contact's device, and a generic delete could end a copy or free the id of a
/// finished record. Only this module writes and removes these names. The
/// comparison is byte-exact.
pub(crate) const RESERVED_PREFIX: &str = "outbox.";

/// The prefix of the name of a queued copy.
pub(super) const QUEUED_PREFIX: &str = "outbox.q.v1.";

/// The prefix of the name of a finished record.
pub(super) const TERMINAL_PREFIX: &str = "outbox.t.v1.";

/// The prefix of the name of a message copy awaiting its acknowledgement.
pub(super) const AWAITING_PREFIX: &str = "outbox.s.v1.";

/// The text of the id in a name.
fn id_text(id: &MessageId) -> String {
    hex::encode(id.as_bytes())
}

/// The name of the queued copy `id` of `address` at `sequence`.
pub(super) fn queued_name(address: &SessionRecordAddress, sequence: u64, id: &MessageId) -> String {
    format!(
        "{QUEUED_PREFIX}{}.{sequence:016x}.{}",
        address.as_str(),
        id_text(id)
    )
}

/// The name of the finished record `id` of `address`.
pub(super) fn terminal_name(address: &SessionRecordAddress, id: &MessageId) -> String {
    format!("{TERMINAL_PREFIX}{}.{}", address.as_str(), id_text(id))
}

/// The name of the copy `id` of `address` that awaits its acknowledgement.
pub(super) fn awaiting_name(address: &SessionRecordAddress, id: &MessageId) -> String {
    format!("{AWAITING_PREFIX}{}.{}", address.as_str(), id_text(id))
}

/// Whether `name` ends with `.` and the text of `id`: the part of a finished
/// record's name that its value can be compared with.
pub(super) fn name_ends_with_id(name: &str, id: &MessageId) -> bool {
    name.strip_suffix(id_text(id).as_str())
        .is_some_and(|rest| rest.ends_with('.'))
}

/// The names that start with one prefix ending in `.`, as `first <= name <
/// end`.
pub(super) struct NameRange {
    pub(super) first: String,
    pub(super) end: String,
}

impl NameRange {
    /// The range of every name that starts with `prefix`, which ends in `.`.
    fn of_prefix(prefix: &str) -> Self {
        let (first, end) = range_of_prefix(prefix);
        Self { first, end }
    }

    /// Every queued copy.
    pub(super) fn all_queued() -> Self {
        Self::of_prefix(QUEUED_PREFIX)
    }

    /// Every finished record.
    pub(super) fn all_terminal() -> Self {
        Self::of_prefix(TERMINAL_PREFIX)
    }

    /// The copies of every device of one account that await their
    /// acknowledgement.
    pub(super) fn awaiting_account(account_part: &str) -> Self {
        Self::of_prefix(&format!("{AWAITING_PREFIX}{account_part}."))
    }

    /// The copies of every device of one account that await their acknowledgement.
    pub(super) fn awaiting_of_account(account: &AccountId) -> Self {
        Self::awaiting_account(&StoredAddressKey::account_part_of(account))
    }

    /// The queued copies of exactly one device address.
    pub(super) fn queued_address(address: &SessionRecordAddress) -> Self {
        Self::of_prefix(&format!("{QUEUED_PREFIX}{}.", address.as_str()))
    }

    /// The queued copies of one device key, under any device id.
    pub(super) fn queued_key(prefix: &SessionRecordKeyPrefix) -> Self {
        Self::of_prefix(&format!("{QUEUED_PREFIX}{}", prefix.as_str()))
    }

    /// The queued copies of every device of one account.
    pub(super) fn queued_account(account: &AccountId) -> Self {
        Self::of_prefix(&format!(
            "{QUEUED_PREFIX}{}.",
            StoredAddressKey::account_part_of(account)
        ))
    }
}

/// The account part of the address inside a queued name, when the name has the
/// canonical start: two 64-digit lower-case hex parts and their separators.
pub(super) fn queued_account_part(name: &str) -> Option<&str> {
    let address = name.strip_prefix(QUEUED_PREFIX)?;
    StoredAddressKey::parse(address).map(|key| key.account_part())
}

/// What a canonical queued name says about its copy: its sequence, its
/// message id and the name of the finished record of the same identity.
pub(super) struct QueuedIdentity {
    pub(super) terminal_name: String,
    pub(super) id: MessageId,
    pub(super) sequence: u64,
}

/// The identity of the queued name `name`, or `None` when it is not exactly
/// `outbox.q.v1.<canonical address>.<16 lower-case hex digits>.<32 lower-case
/// hex digits>`.
pub(super) fn queued_identity(name: &str) -> Option<QueuedIdentity> {
    let rest = name.strip_prefix(QUEUED_PREFIX)?;
    let (before_id, id_hex) = rest.rsplit_once('.')?;
    let (address, sequence_hex) = before_id.rsplit_once('.')?;
    let id = MessageId::from_bytes(unhex(id_hex)?.try_into().ok()?);
    let sequence_bytes: [u8; 8] = unhex(sequence_hex)?.try_into().ok()?;
    is_canonical_address(address).then(|| QueuedIdentity {
        terminal_name: format!("{TERMINAL_PREFIX}{address}.{id_hex}"),
        id,
        sequence: u64::from_be_bytes(sequence_bytes),
    })
}

/// The message id of the finished record name `name`, or `None` when it is not
/// exactly `outbox.t.v1.<canonical address>.<32 lower-case hex digits>`.
pub(super) fn terminal_identity(name: &str) -> Option<MessageId> {
    address_and_id(name, TERMINAL_PREFIX)
}

/// The message id of the awaiting name `name`, or `None` when it is not exactly
/// `outbox.s.v1.<canonical address>.<32 lower-case hex digits>`.
pub(super) fn awaiting_identity(name: &str) -> Option<MessageId> {
    address_and_id(name, AWAITING_PREFIX)
}

/// The message id of a name `<prefix><canonical address>.<32 lower-case hex
/// digits>`, or `None` for any other name.
fn address_and_id(name: &str, prefix: &str) -> Option<MessageId> {
    split_address_and_id(name, prefix).map(|(_, id, _)| id)
}

/// The finished record that ends the awaiting copy named `name`: its message id and the name of
/// its finished record, or `None` when `name` is not exactly `outbox.s.v1.<canonical
/// address>.<32 lower-case hex digits>`.
pub(super) fn awaiting_ending_name(name: &str) -> Option<(MessageId, String)> {
    let (address, id, id_hex) = split_address_and_id(name, AWAITING_PREFIX)?;
    Some((id, format!("{TERMINAL_PREFIX}{address}.{id_hex}")))
}

/// The canonical address, the message id and the text of the id of a name
/// `<prefix><canonical address>.<32 lower-case hex digits>`.
fn split_address_and_id<'name>(
    name: &'name str,
    prefix: &str,
) -> Option<(&'name str, MessageId, &'name str)> {
    let rest = name.strip_prefix(prefix)?;
    let (address, id_hex) = rest.rsplit_once('.')?;
    let id = MessageId::from_bytes(unhex(id_hex)?.try_into().ok()?);
    is_canonical_address(address).then_some((address, id, id_hex))
}

/// Whether `address` is a session address as `SessionRecordAddress::as_str`
/// writes it: a canonical key part followed by a canonical device id.
fn is_canonical_address(address: &str) -> bool {
    StoredAddressKey::parse(address)
        .and_then(|key| address.get(key.key_prefix().len()..))
        .is_some_and(is_canonical_device_id)
}

/// A device id as `SessionRecordAddress` writes it: a decimal number from 1 to
/// the largest device id, with no sign and no leading zero.
fn is_canonical_device_id(text: &str) -> bool {
    text.parse::<u8>()
        .is_ok_and(|number| (1..=MAX_DEVICE_ID).contains(&number) && number.to_string() == text)
}

#[cfg(test)]
mod tests;
