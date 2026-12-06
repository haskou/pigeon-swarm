// SPDX-License-Identifier: AGPL-3.0-only
//! The strict reader of the provisioning payload, version 1 (ADR 0025 section 2.8.2), which the new
//! device runs at N3.
//!
//! The layout is the table of ADR 0025 section 2.8.2, every integer big-endian. There is one
//! encoding: the length is exact and the entries are in strictly ascending byte order of
//! `sender_account_id || sender_device_key_hash || network_id`, which also forbids two grants for
//! one (sender, network). The correspondents section is in `correspondents`.
//!
//! The reader works on a borrowed slice of the decrypted, `Zeroizing` plaintext and lends the seed
//! as a sub-slice of it: no copy of the seed is made. The caller parses the seed.

use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    device_auth::DEVICE_ADDRESS_HASH_LEN,
    identity_records::linking_bundle::temporary::LINKING_NONCE_BYTES,
    write_grant::{ReceivedWriteGrant, WriteGrant, WriteGrantError},
};

pub use self::correspondents::{
    CORRESPONDENT_COUNT_BYTES, CarriedAccounts, EMPTY_PAYLOAD_BYTES, MAX_CARRIED_CORRESPONDENTS,
};

mod correspondents;

/// The version byte of the payload (ADR 0025 section 2.8.2).
pub const PROVISIONING_VERSION: u8 = 1;

/// The canonical seed: 64 ASCII bytes (ADR 0001 section 2.1).
pub const SEED_LEN: usize = 64;

/// The bytes before the first entry: version, seed, nonce, the two counts.
pub const PAYLOAD_HEADER_BYTES: usize = 1 + SEED_LEN + LINKING_NONCE_BYTES + 4 + 2;

/// The bytes that name the sender of a grant: account id and device-key hash.
pub const GRANT_SENDER_BYTES: usize = ACCOUNT_ID_LEN + DEVICE_ADDRESS_HASH_LEN;

/// Why a received payload was refused (N3). No variant carries payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PayloadError {
    /// The version byte is not [`PROVISIONING_VERSION`].
    #[error("the provisioning payload has an unknown version")]
    UnknownVersion,
    /// The payload ends before a field or an entry does.
    #[error("the provisioning payload is truncated")]
    Truncated,
    /// Bytes remain after the last correspondent.
    #[error("the provisioning payload has bytes after its last field")]
    TrailingBytes,
    /// This message claims more entries than the account holds in all.
    #[error("the provisioning payload carries more grants than its total")]
    CountAboveTotal,
    /// Two entries are in the wrong order or repeat a (sender, network).
    #[error("the provisioning grants are not in strictly ascending order")]
    NotAscending,
    /// The correspondent count is above what the 256 KiB bucket can hold
    /// ([`MAX_CARRIED_CORRESPONDENTS`]); no entry was read.
    #[error("the provisioning payload counts more correspondents than it can hold")]
    TooManyCorrespondents,
    /// Two correspondents are in the wrong order or repeat.
    #[error("the provisioning correspondents are not in strictly ascending order")]
    CorrespondentsNotAscending,
    /// A correspondent is the account that sent the provisioning.
    #[error("the provisioning names its own account as a correspondent")]
    CorrespondentIsSender,
    /// A grant record is not canonical.
    #[error(transparent)]
    Grant(#[from] WriteGrantError),
}

/// The device that sent a carried grant, as the payload names it: public data,
/// in the byte order of the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CarriedSender {
    account_id: [u8; ACCOUNT_ID_LEN],
    device_key_hash: [u8; DEVICE_ADDRESS_HASH_LEN],
}

impl CarriedSender {
    /// The sender from its two 32-byte parts: the `AccountId` and
    /// `SHA-256("pigeon.device-address.v1" || device key)`.
    #[must_use]
    pub const fn from_parts(
        account_id: [u8; ACCOUNT_ID_LEN],
        device_key_hash: [u8; DEVICE_ADDRESS_HASH_LEN],
    ) -> Self {
        Self {
            account_id,
            device_key_hash,
        }
    }

    /// The account part of the address.
    #[must_use]
    pub const fn account_id(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.account_id
    }

    /// The device part of the address.
    #[must_use]
    pub const fn device_key_hash(&self) -> &[u8; DEVICE_ADDRESS_HASH_LEN] {
        &self.device_key_hash
    }
}

/// One write grant with the device that sent it, as the reader of a payload
/// gets it: whatever the sender's store held, the key is a received key. It holds
/// a private write key and wipes it on drop. It has no `Debug`, `Clone` or
/// `Display`.
pub struct ReceivedCarriedGrant {
    sender: CarriedSender,
    grant: ReceivedWriteGrant,
}

impl ReceivedCarriedGrant {
    /// A grant `sender` gave to this account.
    #[must_use]
    pub const fn new(sender: CarriedSender, grant: ReceivedWriteGrant) -> Self {
        Self { sender, grant }
    }

    /// The device that sent the grant.
    #[must_use]
    pub const fn sender(&self) -> &CarriedSender {
        &self.sender
    }

    /// The grant.
    #[must_use]
    pub const fn grant(&self) -> &ReceivedWriteGrant {
        &self.grant
    }

    /// The order of the payload: sender, then network id.
    fn order_key(&self) -> (&CarriedSender, &[u8]) {
        (&self.sender, self.grant.network_id().as_bytes())
    }
}

/// A payload that passed the strict reader. It borrows the decrypted
/// plaintext, so the seed stays where it was decrypted.
pub struct ProvisioningPayload<'plaintext> {
    seed: &'plaintext [u8],
    nonce: [u8; LINKING_NONCE_BYTES],
    total_grant_count: u32,
    grants: Vec<ReceivedCarriedGrant>,
    correspondents: CarriedAccounts,
}

impl ProvisioningPayload<'_> {
    /// The bytes of the seed, where they were decrypted: exactly [`SEED_LEN`]
    /// bytes, not yet checked to be a canonical seed.
    #[must_use]
    pub const fn seed_bytes(&self) -> &[u8] {
        self.seed
    }

    /// The nonce the existing device wrote, for the comparison of N4.
    #[must_use]
    pub const fn nonce(&self) -> &[u8; LINKING_NONCE_BYTES] {
        &self.nonce
    }

    /// Every grant the existing device holds, this message's included.
    #[must_use]
    pub const fn total_grant_count(&self) -> u32 {
        self.total_grant_count
    }

    /// The grants of this message, in the payload's order.
    #[must_use]
    pub fn grants(&self) -> &[ReceivedCarriedGrant] {
        &self.grants
    }

    /// Takes the grants out, leaving none behind.
    #[must_use]
    pub fn into_grants(self) -> Vec<ReceivedCarriedGrant> {
        self.grants
    }

    /// The accounts the existing device accepted as correspondents, in the
    /// payload's strictly ascending order, none of them the sender's own.
    #[must_use]
    pub fn correspondents(&self) -> &[[u8; ACCOUNT_ID_LEN]] {
        &self.correspondents
    }

    /// Takes the correspondents out, leaving none behind. The copy is wiped on
    /// drop: the plaintext it was read from is wiped when the session ends,
    /// which is earlier than the activation that stores it.
    #[must_use]
    pub fn take_correspondents(&mut self) -> CarriedAccounts {
        std::mem::take(&mut self.correspondents)
    }
}

/// Reads `payload` strictly (ADR 0025 section 2.8.3, N3): version, exact
/// length, counts, entry order, every grant record and the accepted
/// correspondents section. `sender` is the account that sent the frame (the
/// hash of the message's identity key): it is never one of its own
/// correspondents.
///
/// # Errors
///
/// A [`PayloadError`] naming the first rule the payload breaks.
pub fn parse_payload<'plaintext>(
    payload: &'plaintext [u8],
    sender: &AccountId,
) -> Result<ProvisioningPayload<'plaintext>, PayloadError> {
    let (&version, rest) = payload.split_first().ok_or(PayloadError::Truncated)?;
    if version != PROVISIONING_VERSION {
        return Err(PayloadError::UnknownVersion);
    }
    let (seed, rest) = rest
        .split_at_checked(SEED_LEN)
        .ok_or(PayloadError::Truncated)?;
    let (nonce, rest) = take_array::<LINKING_NONCE_BYTES>(rest)?;
    let (total, rest) = take_array::<4>(rest)?;
    let (count, mut rest) = take_array::<2>(rest)?;
    let total_grant_count = u32::from_be_bytes(total);
    let grant_count = u16::from_be_bytes(count);
    if u32::from(grant_count) > total_grant_count {
        return Err(PayloadError::CountAboveTotal);
    }
    let mut grants: Vec<ReceivedCarriedGrant> =
        Vec::with_capacity(usize::from(grant_count).min(4096));
    for _ in 0..grant_count {
        let (sender, after_sender) = take_sender(rest)?;
        let (grant, used) = WriteGrant::parse_prefix(after_sender)?;
        rest = after_sender.get(used..).ok_or(PayloadError::Truncated)?;
        let entry = ReceivedCarriedGrant::new(sender, grant);
        if grants
            .last()
            .is_some_and(|previous| previous.order_key() >= entry.order_key())
        {
            return Err(PayloadError::NotAscending);
        }
        grants.push(entry);
    }
    let correspondents = correspondents::read(rest, sender)?;
    Ok(ProvisioningPayload {
        seed,
        nonce,
        total_grant_count,
        grants,
        correspondents,
    })
}

/// The first `N` bytes of `bytes` and the rest.
fn take_array<const N: usize>(bytes: &[u8]) -> Result<([u8; N], &[u8]), PayloadError> {
    let (head, rest) = bytes.split_at_checked(N).ok_or(PayloadError::Truncated)?;
    let array = <[u8; N]>::try_from(head).map_err(|_| PayloadError::Truncated)?;
    Ok((array, rest))
}

/// The sender of an entry and the bytes after it.
fn take_sender(bytes: &[u8]) -> Result<(CarriedSender, &[u8]), PayloadError> {
    let (account_id, rest) = take_array::<ACCOUNT_ID_LEN>(bytes)?;
    let (device_key_hash, rest) = take_array::<DEVICE_ADDRESS_HASH_LEN>(rest)?;
    Ok((CarriedSender::from_parts(account_id, device_key_hash), rest))
}

#[cfg(test)]
mod tests;
