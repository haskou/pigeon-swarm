// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device grant batch: the body of the envelope entry of kind `0x0D`
//! (spec §3.8.11, "The batch" and "Kind"; row V21 of the wire-format table).
//! In v1 it is the only payload a device sends to another device of its own
//! account, and it carries write grants.
//!
//! Layout, version 1, every number big-endian:
//!
//! | Offset | Bytes | Field |
//! |---|---|---|
//! | 0 | 1 | `batch_version`, [`BATCH_VERSION`] |
//! | 1 | 2 | `grant_count`, at least 1 |
//! | 3 | ... | `grant_count` entries: `sender_account_id (32) \|\| sender_device_key_hash (32) \|\| write-grant record` |
//!
//! **One encoding.** The body is exactly `3 + sum of entry lengths` bytes, and
//! the entries are strictly ascending by (account, key hash, network id), so no
//! value has two encodings and no (sender, network) repeats in one message.
//!
//! **Writing.** The batch holds a private write key, so it is written only
//! inside a `SecretPayload`, by [`write`], from borrowed [`OutgoingOwnGrant`]s
//! and through `WriteGrant::append_to`. The plan ([`planned_length`]) refuses
//! what the reader would refuse before a byte is written.
//!
//! **Reading.** [`OwnGrantBatch::read`] takes the body of the entry and refuses
//! the whole batch for any deviation, with a typed error that carries no byte.
//! Each grant goes through `WriteGrant::parse_prefix`, which yields a
//! `ReceivedWriteGrant`. Whether an entry may be kept (it names the sending
//! device, its network is listed, the sender holds the id) is the caller's
//! decision, not this module's.
//!
//! **The kind rule** ([`PayloadOrigin`]) is checked on the located envelope,
//! before any body is read.

use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    device_auth::{DEVICE_ADDRESS_HASH_LEN, DeviceAuthPublicKey},
    secret_payload::SecretPayload,
    write_grant::{ReceivedWriteGrant, WriteGrant},
};
use pigeon_proto::payload_envelope::{EnvelopeLayout, PayloadEnvelopeError, PayloadKind};

use crate::error::CoreError;

/// The `batch_version` byte (spec §3.8.11): the one version, and the floor.
pub const BATCH_VERSION: u8 = 0x01;

/// Bytes before the first entry: the version and the 2-byte count.
const HEADER_BYTES: usize = 3;

/// Bytes that name the sender of an entry: its account and the hash of its
/// device key.
const SENDER_BYTES: usize = ACCOUNT_ID_LEN + DEVICE_ADDRESS_HASH_LEN;

/// How an envelope relates to the account that opens it, which decides the
/// kinds it may carry (spec §3.8.11, "Kind": the kind rule).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PayloadOrigin {
    /// The claimed sender account is the opening account.
    OwnAccount,
    /// Any other account.
    OtherAccount,
}

impl PayloadOrigin {
    /// The origin of a message that claims `claimed` and is opened by
    /// `opening`. The claim is compared as an `AccountId`, never as a bare
    /// identity key: one classical key belongs to many accounts.
    pub(crate) fn of(claimed: &AccountId, opening: &AccountId) -> Self {
        if claimed == opening {
            Self::OwnAccount
        } else {
            Self::OtherAccount
        }
    }

    /// Checks the kinds of `layout` against the kind rule: a payload from the
    /// opening account is exactly one entry of kind `0x0D`; a payload from
    /// any other account has none.
    ///
    /// # Errors
    /// [`PayloadEnvelopeError::OwnPayloadNotGrantBatch`] and
    /// [`PayloadEnvelopeError::GrantBatchFromAnotherAccount`].
    pub(super) fn check(self, layout: &EnvelopeLayout) -> Result<(), PayloadEnvelopeError> {
        match self {
            Self::OwnAccount if !layout.is_only(PayloadKind::OwnGrantBatch) => {
                Err(PayloadEnvelopeError::OwnPayloadNotGrantBatch)
            }
            Self::OtherAccount if layout.range(PayloadKind::OwnGrantBatch).is_some() => {
                Err(PayloadEnvelopeError::GrantBatchFromAnotherAccount)
            }
            Self::OwnAccount | Self::OtherAccount => Ok(()),
        }
    }
}

/// One entry of a batch as it was read: the sender it names and its grant.
///
/// Both halves of the sender are claims of the payload; the session
/// authenticates the payload, not the entry. The grant is a
/// `ReceivedWriteGrant`, which wipes its private key on drop. No `Debug`,
/// `Display`, `Clone` or `Serialize`: it holds a write key.
pub struct OwnGrantEntry {
    account_id: [u8; ACCOUNT_ID_LEN],
    device_key_hash: [u8; DEVICE_ADDRESS_HASH_LEN],
    grant: ReceivedWriteGrant,
}

impl OwnGrantEntry {
    /// The account the entry names as its sender.
    #[must_use]
    pub const fn account_id(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.account_id
    }

    /// The hash of the device key the entry names as its sender. A caller
    /// compares it with the hash it computes from the typed key of the bound
    /// sender (`DeviceAuthPublicKey::device_address_hash`), never with text.
    #[must_use]
    pub const fn device_key_hash(&self) -> &[u8; DEVICE_ADDRESS_HASH_LEN] {
        &self.device_key_hash
    }

    /// The grant of the entry.
    #[must_use]
    pub const fn grant(&self) -> &ReceivedWriteGrant {
        &self.grant
    }

    /// The grant, leaving the claimed sender behind.
    #[must_use]
    pub fn into_grant(self) -> ReceivedWriteGrant {
        self.grant
    }

    /// The order of the batch: account, key hash, then network id (spec
    /// §3.8.7).
    fn order_key(&self) -> (&[u8; ACCOUNT_ID_LEN], &[u8; DEVICE_ADDRESS_HASH_LEN], &[u8]) {
        (
            &self.account_id,
            &self.device_key_hash,
            self.grant.network_id().as_bytes(),
        )
    }
}

/// A batch that was read: one or more entries in strictly ascending order.
/// Taken from an open once ([`crate::inbox::OpenOutcome::take_own_grant_batch`]).
/// No `Debug`, `Display`, `Clone` or `Serialize`: it holds write keys, wiped
/// through [`OwnGrantEntry`] on drop.
pub struct OwnGrantBatch {
    entries: Vec<OwnGrantEntry>,
}

impl OwnGrantBatch {
    /// The entries, in the order of the batch; never empty.
    #[must_use]
    pub fn entries(&self) -> &[OwnGrantEntry] {
        &self.entries
    }

    /// The entries, leaving none behind.
    #[must_use]
    pub fn into_entries(self) -> Vec<OwnGrantEntry> {
        self.entries
    }

    /// Reads `body`, the body of the envelope entry of kind `0x0D`, strictly.
    ///
    /// # Errors
    /// [`PayloadEnvelopeError::GrantBatchVersion`] for a version other than
    /// [`BATCH_VERSION`]; [`PayloadEnvelopeError::GrantBatchEmpty`] for a count
    /// of zero; [`PayloadEnvelopeError::GrantBatchTruncated`] for a header or an
    /// entry cut short; [`PayloadEnvelopeError::GrantBatchNotAscending`] for an
    /// equal or descending entry; [`PayloadEnvelopeError::GrantBatchTrailingBytes`]
    /// for a byte after the counted entries; [`CoreError::WriteGrant`] for a
    /// grant record the reader of `pigeon-crypto` refuses. None carries a byte
    /// of the body.
    pub(super) fn read(body: &[u8]) -> Result<Self, CoreError> {
        let (header, mut rest) = body
            .split_at_checked(HEADER_BYTES)
            .ok_or(PayloadEnvelopeError::GrantBatchTruncated)?;
        let &[version, count_high, count_low] = header else {
            return Err(PayloadEnvelopeError::GrantBatchTruncated.into());
        };
        if version != BATCH_VERSION {
            return Err(PayloadEnvelopeError::GrantBatchVersion.into());
        }
        let count = u16::from_be_bytes([count_high, count_low]);
        if count == 0 {
            return Err(PayloadEnvelopeError::GrantBatchEmpty.into());
        }
        // No room is reserved from the count: it is a number of the network,
        // and the entries that follow can never be more than the body holds.
        let mut entries: Vec<OwnGrantEntry> = Vec::new();
        for _ in 0..count {
            let entry = read_entry(&mut rest)?;
            if entries
                .last()
                .is_some_and(|previous| previous.order_key() >= entry.order_key())
            {
                return Err(PayloadEnvelopeError::GrantBatchNotAscending.into());
            }
            entries.push(entry);
        }
        if !rest.is_empty() {
            return Err(PayloadEnvelopeError::GrantBatchTrailingBytes.into());
        }
        Ok(Self { entries })
    }
}

/// Reads the entry at the start of `rest` and moves `rest` past it.
fn read_entry(rest: &mut &[u8]) -> Result<OwnGrantEntry, CoreError> {
    let (sender, after_sender) = rest
        .split_at_checked(SENDER_BYTES)
        .ok_or(PayloadEnvelopeError::GrantBatchTruncated)?;
    let (account_id, device_key_hash) = sender.split_at(ACCOUNT_ID_LEN);
    let account_id = <[u8; ACCOUNT_ID_LEN]>::try_from(account_id)
        .map_err(|_| PayloadEnvelopeError::GrantBatchTruncated)?;
    let device_key_hash = <[u8; DEVICE_ADDRESS_HASH_LEN]>::try_from(device_key_hash)
        .map_err(|_| PayloadEnvelopeError::GrantBatchTruncated)?;
    let (grant, used) = WriteGrant::parse_prefix(after_sender)?;
    *rest = after_sender
        .get(used..)
        .ok_or(PayloadEnvelopeError::GrantBatchTruncated)?;
    Ok(OwnGrantEntry {
        account_id,
        device_key_hash,
        grant,
    })
}

/// One entry a device plans to write: its own account, its own device key and
/// a grant of its own. Borrows the grant; holds no copy of the key.
///
/// No `Debug`, `Clone` or `Serialize`: it borrows a secret.
pub struct OutgoingOwnGrant<'a> {
    account_id: [u8; ACCOUNT_ID_LEN],
    device_key_hash: [u8; DEVICE_ADDRESS_HASH_LEN],
    grant: &'a WriteGrant,
}

impl<'a> OutgoingOwnGrant<'a> {
    /// The entry of the device that holds `device_key` in the account
    /// `account_id`, carrying `grant`. The key hash is computed from the typed
    /// key (`DeviceAuthPublicKey::device_address_hash`), never taken as bytes.
    #[must_use]
    pub fn new(
        account_id: &AccountId,
        device_key: &DeviceAuthPublicKey,
        grant: &'a WriteGrant,
    ) -> Self {
        Self {
            account_id: *account_id.as_bytes(),
            device_key_hash: device_key.device_address_hash(),
            grant,
        }
    }

    /// The order of the batch: account, key hash, then network id.
    fn order_key(&self) -> (&[u8; ACCOUNT_ID_LEN], &[u8; DEVICE_ADDRESS_HASH_LEN], &[u8]) {
        (
            &self.account_id,
            &self.device_key_hash,
            self.grant.network_id().as_bytes(),
        )
    }
}

/// The length of the body of a batch of `entries`, after the checks the reader
/// makes: at least one entry, strictly ascending, a count a `u16` holds.
///
/// # Errors
/// [`PayloadEnvelopeError::GrantBatchEmpty`];
/// [`PayloadEnvelopeError::GrantBatchNotAscending`];
/// [`PayloadEnvelopeError::BodyTooLarge`] for more entries than the count
/// holds.
pub(super) fn planned_length(entries: &[OutgoingOwnGrant<'_>]) -> Result<usize, CoreError> {
    if entries.is_empty() {
        return Err(PayloadEnvelopeError::GrantBatchEmpty.into());
    }
    if u16::try_from(entries.len()).is_err() {
        return Err(PayloadEnvelopeError::BodyTooLarge.into());
    }
    if entries
        .windows(2)
        .any(|pair| matches!(pair, [left, right] if left.order_key() >= right.order_key()))
    {
        return Err(PayloadEnvelopeError::GrantBatchNotAscending.into());
    }
    Ok(entries.iter().fold(HEADER_BYTES, |total, entry| {
        total + SENDER_BYTES + entry.grant.encoded_len()
    }))
}

/// Writes the body of a batch of `entries` into `out`. The caller planned it
/// with [`planned_length`], so the reader accepts what is written here.
pub(super) fn write(
    entries: &[OutgoingOwnGrant<'_>],
    out: &mut SecretPayload,
) -> Result<(), CoreError> {
    let count = u16::try_from(entries.len()).map_err(|_| PayloadEnvelopeError::BodyTooLarge)?;
    out.extend_from_slice(&[BATCH_VERSION])?;
    out.extend_from_slice(&count.to_be_bytes())?;
    for entry in entries {
        out.extend_from_slice(&entry.account_id)?;
        out.extend_from_slice(&entry.device_key_hash)?;
        entry.grant.append_to(out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
