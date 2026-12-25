// SPDX-License-Identifier: AGPL-3.0-only
//! The record names of the outbox, computed from typed parts and compared,
//! never parsed into a send target.
//!
//! A queued copy is `outbox.q.v1.<session address>.<sequence>.<kind>.<message id>`, where the
//! kind is one lower-case letter (`c` a control copy, `f` the first seal of a text, `r` its
//! re-seal) that lets the delivery state of a copy be read from its name alone, a
//! pending text `outbox.p.v1.<session address>.<sequence>.<message id>`, a
//! copy awaiting its acknowledgement `outbox.s.v1.<session address>.<message
//! id>` and a finished record `outbox.t.v1.<session address>.<message id>`. An unsent text is
//! `outbox.u.v1.<account>.<sequence>.<row id>`: it goes to no device yet, so its name has the
//! account alone, as 64 lower-case hex digits, and the id its history row will have. The
//! address exactly as `SessionRecordAddress::as_str` writes it, the sequence as 16
//! lower-case hex digits (so name order is number order) and the id as 32
//! lower-case hex digits. The `.` after the address is part of every range:
//! the address of device id 1 is a text prefix of the address of id 12. A range
//! ends where its last `.` is replaced by `/`, the next byte, so it holds
//! exactly the names that start with it.

use pigeon_core::history::row_id::RowId;
use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::state::{CopyKind, Round};
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_crypto::device_auth::DEVICE_ADDRESS_HASH_LEN;
use pigeon_crypto::hex;
use pigeon_crypto::session::record::{
    SessionRecordAddress, SessionRecordKeyPrefix, StoredAddressKey,
};
use pigeon_proto::identity_records::MAX_DEVICE_ID;

use super::awaiting::{AwaitingFacts, AwaitingRecord};
use super::copy::QueuedCopy;
use super::pending::PendingCopy;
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

/// The prefix of the name of a pending text.
pub(super) const PENDING_PREFIX: &str = "outbox.p.v1.";

/// The prefix of the name of a finished record.
pub(super) const TERMINAL_PREFIX: &str = "outbox.t.v1.";

/// The prefix of the name of a message copy awaiting its acknowledgement.
pub(super) const AWAITING_PREFIX: &str = "outbox.s.v1.";

/// The prefix of the name of an unsent text.
pub(super) const UNSENT_PREFIX: &str = "outbox.u.v1.";

/// The text of the id in a name.
fn id_text(id: &MessageId) -> String {
    hex::encode(id.as_bytes())
}

/// The letter of a copy kind in a queued name.
const fn kind_letter(kind: CopyKind) -> char {
    match kind {
        CopyKind::Control => 'c',
        CopyKind::Message(Round::First) => 'f',
        CopyKind::Message(Round::Reseal) => 'r',
    }
}

/// The copy kind that the letter of a queued name stands for.
fn kind_of_letter(letter: &str) -> Option<CopyKind> {
    [
        CopyKind::Control,
        CopyKind::Message(Round::First),
        CopyKind::Message(Round::Reseal),
    ]
    .into_iter()
    .find(|kind| letter.chars().eq([kind_letter(*kind)]))
}

/// The name of the queued copy `id` of `address` at `sequence`, of the kind `kind`.
pub(super) fn queued_name(
    address: &SessionRecordAddress,
    sequence: u64,
    kind: CopyKind,
    id: &MessageId,
) -> String {
    format!(
        "{QUEUED_PREFIX}{}.{sequence:016x}.{}.{}",
        address.as_str(),
        kind_letter(kind),
        id_text(id)
    )
}

/// The name of the pending text `id` of `address` at `sequence`.
pub(super) fn pending_name(
    address: &SessionRecordAddress,
    sequence: u64,
    id: &MessageId,
) -> String {
    format!(
        "{PENDING_PREFIX}{}.{sequence:016x}.{}",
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

/// The name of the unsent text `id` of `account` at `sequence`.
pub(super) fn unsent_name(account: &AccountId, sequence: u64, id: &RowId) -> String {
    format!(
        "{UNSENT_PREFIX}{}.{sequence:016x}.{}",
        StoredAddressKey::account_part_of(account),
        hex::encode(id.as_bytes())
    )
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

    /// From the name `first` up to and including the name `last`, two names of one family.
    pub(super) fn through(first: &str, last: &str) -> Self {
        Self {
            first: first.to_owned(),
            end: format!("{last}."),
        }
    }

    /// Every queued copy.
    pub(super) fn all_queued() -> Self {
        Self::of_prefix(QUEUED_PREFIX)
    }

    /// Every pending text.
    pub(super) fn all_pending() -> Self {
        Self::of_prefix(PENDING_PREFIX)
    }

    /// Every finished record.
    pub(super) fn all_terminal() -> Self {
        Self::of_prefix(TERMINAL_PREFIX)
    }

    /// Every copy that awaits its acknowledgement.
    pub(super) fn all_awaiting() -> Self {
        Self::of_prefix(AWAITING_PREFIX)
    }

    /// The copies of every device of one account that await their
    /// acknowledgement, from the account part of an address.
    pub(super) fn awaiting_account(account_part: &str) -> Self {
        Self::of_prefix(&format!("{AWAITING_PREFIX}{account_part}."))
    }

    /// The copies of every device of one account that await their
    /// acknowledgement.
    pub(super) fn awaiting_of_account(account: &AccountId) -> Self {
        Self::awaiting_account(&StoredAddressKey::account_part_of(account))
    }

    /// The copies of exactly one device address that await their
    /// acknowledgement.
    pub(super) fn awaiting_address(address: &SessionRecordAddress) -> Self {
        Self::of_prefix(&format!("{AWAITING_PREFIX}{}.", address.as_str()))
    }

    /// The copies of one device key, under any device id, that await their
    /// acknowledgement.
    pub(super) fn awaiting_key(prefix: &SessionRecordKeyPrefix) -> Self {
        Self::of_prefix(&format!("{AWAITING_PREFIX}{}", prefix.as_str()))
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

    /// The pending texts of exactly one device address.
    pub(super) fn pending_address(address: &SessionRecordAddress) -> Self {
        Self::of_prefix(&format!("{PENDING_PREFIX}{}.", address.as_str()))
    }

    /// The pending texts of one device key, under any device id.
    pub(super) fn pending_key(prefix: &SessionRecordKeyPrefix) -> Self {
        Self::of_prefix(&format!("{PENDING_PREFIX}{}", prefix.as_str()))
    }

    /// The pending texts of every device of one account.
    pub(super) fn pending_account(account: &AccountId) -> Self {
        Self::of_prefix(&format!(
            "{PENDING_PREFIX}{}.",
            StoredAddressKey::account_part_of(account)
        ))
    }

    /// Every unsent text.
    pub(super) fn all_unsent() -> Self {
        Self::of_prefix(UNSENT_PREFIX)
    }

    /// The unsent texts of one account.
    pub(super) fn unsent_account(account: &AccountId) -> Self {
        Self::of_prefix(&format!(
            "{UNSENT_PREFIX}{}.",
            StoredAddressKey::account_part_of(account)
        ))
    }
}

/// The account part of the address inside a name of the family `prefix`, when the name has the
/// canonical start: two 64-digit lower-case hex parts and their separators.
pub(super) fn account_part<'name>(name: &'name str, prefix: &str) -> Option<&'name str> {
    let address = name.strip_prefix(prefix)?;
    StoredAddressKey::parse(address).map(|key| key.account_part())
}

/// The device key hash of the address inside a name of the family `prefix`, when the name has the
/// canonical start. What follows the key is not read, so the answer is there for exactly the names
/// that the range of a key reaches, a damaged one included.
pub(super) fn key_hash(name: &str, prefix: &str) -> Option<[u8; DEVICE_ADDRESS_HASH_LEN]> {
    let key = StoredAddressKey::parse(name.strip_prefix(prefix)?)?;
    unhex(key.key_hash_part())?.try_into().ok()
}

/// The account part of the address inside a queued name.
pub(super) fn queued_account_part(name: &str) -> Option<&str> {
    account_part(name, QUEUED_PREFIX)
}

/// The account part of the address inside a pending name.
pub(super) fn pending_account_part(name: &str) -> Option<&str> {
    account_part(name, PENDING_PREFIX)
}

/// The account part of the address inside an awaiting name.
pub(super) fn awaiting_account_part(name: &str) -> Option<&str> {
    account_part(name, AWAITING_PREFIX)
}

/// What a canonical queued or pending name says about its copy: its sequence, its
/// message id, the kind of a queued copy and the name of the finished record of the same
/// identity.
pub(super) struct SequencedIdentity {
    pub(super) address: String,
    pub(super) terminal_name: String,
    pub(super) id: MessageId,
    pub(super) sequence: u64,
    /// The kind a queued name carries; `None` for a pending name, which has none.
    pub(super) kind: Option<CopyKind>,
}

/// The identity of the queued name `name`, or `None` when it is not exactly
/// `outbox.q.v1.<canonical address>.<16 lower-case hex digits>.<kind letter>.<32 lower-case
/// hex digits>`.
pub(super) fn queued_identity(name: &str) -> Option<SequencedIdentity> {
    let rest = name.strip_prefix(QUEUED_PREFIX)?;
    let (before_id, id_hex) = rest.rsplit_once('.')?;
    let (before_kind, letter) = before_id.rsplit_once('.')?;
    let kind = kind_of_letter(letter)?;
    let identity = sequenced_identity(
        &format!("{QUEUED_PREFIX}{before_kind}.{id_hex}"),
        QUEUED_PREFIX,
    )?;
    Some(SequencedIdentity {
        kind: Some(kind),
        ..identity
    })
}

/// The identity of the pending name `name`, or `None` when it is not exactly
/// `outbox.p.v1.<canonical address>.<16 lower-case hex digits>.<32 lower-case
/// hex digits>`.
pub(super) fn pending_identity(name: &str) -> Option<SequencedIdentity> {
    sequenced_identity(name, PENDING_PREFIX)
}

/// The identity of a name `<prefix><canonical address>.<sequence>.<id>`.
fn sequenced_identity(name: &str, prefix: &str) -> Option<SequencedIdentity> {
    let rest = name.strip_prefix(prefix)?;
    let (before_id, id_hex) = rest.rsplit_once('.')?;
    let (address, sequence_hex) = before_id.rsplit_once('.')?;
    let id = id_of_hex(id_hex)?;
    let sequence_bytes: [u8; 8] = unhex(sequence_hex)?.try_into().ok()?;
    is_canonical_address(address).then(|| SequencedIdentity {
        address: address.to_owned(),
        terminal_name: format!("{TERMINAL_PREFIX}{address}.{id_hex}"),
        id,
        sequence: u64::from_be_bytes(sequence_bytes),
        kind: None,
    })
}

/// What a canonical unsent name says about its text besides its account, which no reader takes
/// from the digits of a name.
pub(super) struct UnsentIdentity {
    pub(super) id: RowId,
    pub(super) sequence: u64,
}

/// The identity of the unsent name `name`, or `None` when it is not exactly
/// `outbox.u.v1.<64 lower-case hex digits>.<16 lower-case hex digits>.<32 lower-case hex digits>`.
pub(super) fn unsent_identity(name: &str) -> Option<UnsentIdentity> {
    let rest = name.strip_prefix(UNSENT_PREFIX)?;
    let (before_id, id_hex) = rest.rsplit_once('.')?;
    let (account_hex, sequence_hex) = before_id.rsplit_once('.')?;
    let sequence: [u8; 8] = unhex(sequence_hex)?.try_into().ok()?;
    let id = unhex(id_hex)?.try_into().ok()?;
    (unhex(account_hex)?.len() == ACCOUNT_ID_LEN).then(|| UnsentIdentity {
        id: RowId::from_bytes(id),
        sequence: u64::from_be_bytes(sequence),
    })
}

/// What a canonical awaiting name says about its copy: the address text it was
/// sent to, its message id and the name of the finished record of the same
/// identity. The address is only compared with the addresses of the holders the
/// caller computed, never turned into a send target.
pub(super) struct AwaitingIdentity {
    pub(super) address: String,
    pub(super) terminal_name: String,
    pub(super) id: MessageId,
}

/// The queued copy a row holds, when the row is canonical: the name is exactly a queued name and
/// the value is a copy that says the id, the sequence and the kind of its name. The one test of
/// every reader that acts on the value of a queued row.
pub(super) fn canonical_queued(
    name: &str,
    value: &[u8],
) -> Option<(SequencedIdentity, QueuedCopy)> {
    let identity = queued_identity(name)?;
    let copy = QueuedCopy::decode(value).filter(|copy| {
        copy.id() == &identity.id
            && copy.sequence() == identity.sequence
            && Some(copy.attempt().kind()) == identity.kind
    })?;
    Some((identity, copy))
}

/// The pending text a row holds, when the row is canonical: the name is exactly a pending name and
/// the value is a text that says the id and the sequence of its name, and the address of its
/// name is the one the name is recomputed from.
pub(super) fn canonical_pending(
    name: &str,
    value: &[u8],
) -> Option<(SequencedIdentity, PendingCopy)> {
    let identity = pending_identity(name)?;
    let copy = PendingCopy::decode(value)
        .filter(|copy| copy.id() == &identity.id && copy.sequence() == identity.sequence)?;
    Some((identity, copy))
}

/// The awaiting record a row holds, when the row is canonical: the name is exactly an awaiting
/// name and the value says the id of its name.
pub(super) fn canonical_awaiting(
    name: &str,
    value: &[u8],
) -> Option<(AwaitingIdentity, AwaitingFacts)> {
    let identity = awaiting_identity(name)?;
    let facts = AwaitingFacts::decode(value).filter(|facts| *facts.id() == identity.id)?;
    Some((identity, facts))
}

/// The awaiting record under `name` with the state of its copy, whose key is checked, or `None`
/// for a name or a value that is not canonical, or a value of another name.
pub(super) fn canonical_awaiting_record(name: &str, value: &[u8]) -> Option<AwaitingRecord> {
    let identity = awaiting_identity(name)?;
    AwaitingRecord::decode(value).filter(|record| *record.id() == identity.id)
}

/// The message id of the finished record name `name`, or `None` when it is not
/// exactly `outbox.t.v1.<canonical address>.<32 lower-case hex digits>`.
pub(super) fn terminal_identity(name: &str) -> Option<MessageId> {
    address_and_id(name, TERMINAL_PREFIX).map(|(_address, id)| id)
}

/// The identity of the awaiting name `name`, or `None` when it is not exactly
/// `outbox.s.v1.<canonical address>.<32 lower-case hex digits>`.
pub(super) fn awaiting_identity(name: &str) -> Option<AwaitingIdentity> {
    let (address, id) = address_and_id(name, AWAITING_PREFIX)?;
    Some(AwaitingIdentity {
        terminal_name: format!("{TERMINAL_PREFIX}{address}.{}", id_text(&id)),
        address: address.to_owned(),
        id,
    })
}

/// The address text and the message id of a name `<prefix><canonical
/// address>.<32 lower-case hex digits>`, or `None` for any other name.
fn address_and_id<'name>(name: &'name str, prefix: &str) -> Option<(&'name str, MessageId)> {
    let rest = name.strip_prefix(prefix)?;
    let (address, id_hex) = rest.rsplit_once('.')?;
    let id = id_of_hex(id_hex)?;
    is_canonical_address(address).then_some((address, id))
}

/// The message id of 32 lower-case hex digits: the one parse of the id part of every name.
fn id_of_hex(id_hex: &str) -> Option<MessageId> {
    Some(MessageId::from_bytes(unhex(id_hex)?.try_into().ok()?))
}

/// The message id a name ends with: the text after its last `.`, when it is 32 lower-case hex
/// digits. Whether the rest of the name is canonical is for the parser of its family.
pub(super) fn trailing_id(name: &str) -> Option<MessageId> {
    id_of_hex(name.rsplit_once('.')?.1)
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
