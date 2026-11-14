// SPDX-License-Identifier: AGPL-3.0-only
//! The provisioning payload, version 1 (ADR 0025 section 2.8.2): the writer of
//! the existing device and the strict reader the new device runs at N3.
//!
//! ```text
//! u8 provisioning_version (1) || seed (64) || linking_nonce (16)
//!   || u32 total_grant_count || u16 grant_count || grant_count entries
//!   || u16 correspondent_count || correspondent_count x account_id (32)
//! entry: sender_account_id (32) || sender_device_key_hash (32) || write-grant record
//! ```
//!
//! Every integer is big-endian. There is one encoding: the payload is exactly
//! `87 + sum of entry lengths + 2 + 32 x correspondent_count` bytes, and the
//! entries are in strictly ascending byte order of
//! `sender_account_id || sender_device_key_hash || network_id`, which also
//! forbids two grants for one (sender, network). The accepted correspondents
//! section is in the `correspondents` module: it follows the grants and has its own
//! canonical form.
//!
//! The writer puts the seed and the private write keys straight into the
//! [`ProvisioningPlaintext`] (one `SecretPayload`, PS-680), through the
//! `pigeon-crypto` exits of the seed and of the grant. It holds a key this device
//! made or one it received ([`CarriedGrant`]); what a reader gets is always a
//! received key ([`ReceivedCarriedGrant`], card PS-864). The reader works on a
//! borrowed slice of the decrypted, `Zeroizing` plaintext and hands the seed's
//! 64 bytes back as a sub-slice for `Seed::from_provisioning`: no `String`, no
//! `Vec` copy of the seed is made.

use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    device_auth::{DEVICE_ADDRESS_HASH_LEN, DeviceAuthPublicKey},
    error::SeedError,
    identity_records::linking_bundle::temporary::LINKING_NONCE_BYTES,
    seed::Seed,
    session::linking::{error::ProvisioningError, plaintext::ProvisioningPlaintext},
    write_grant::{WriteGrant, WriteGrantError},
};

pub use self::correspondents::{
    CORRESPONDENT_COUNT_BYTES, CarriedAccounts, MAX_CARRIED_CORRESPONDENTS,
};
pub use super::grants::{CarriedGrant, ReceivedCarriedGrant};

mod correspondents;

/// The version byte of the payload (ADR 0025 section 2.8.2).
pub const PROVISIONING_VERSION: u8 = 1;

/// The canonical seed: 64 ASCII bytes (ADR 0001 section 2.1). A test ties it to
/// `Seed::from_provisioning`, which refuses any other length.
pub const SEED_LEN: usize = 64;

/// The bytes before the first entry: version, seed, nonce, the two counts.
pub const PAYLOAD_HEADER_BYTES: usize = 1 + SEED_LEN + LINKING_NONCE_BYTES + 4 + 2;

/// The bytes that name the sender of a grant: account id and device-key hash.
pub const GRANT_SENDER_BYTES: usize = ACCOUNT_ID_LEN + DEVICE_ADDRESS_HASH_LEN;

/// Why a grant sender address cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the sender device address is not 64 hex digits, a dot and 64 hex digits")]
pub struct SenderAddressError;

/// The device that sent a grant: the account part and the device part of its
/// address (ADR 0011 section 2.6, decision S2). Public data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GrantSender {
    account_id: [u8; ACCOUNT_ID_LEN],
    device_key_hash: [u8; DEVICE_ADDRESS_HASH_LEN],
}

impl GrantSender {
    /// The sender address of the device of `account_id` that holds
    /// `device_key`: the device part is computed by `pigeon-crypto`
    /// ([`DeviceAuthPublicKey::device_address_hash`]) from the canonical key,
    /// the same derivation as the libsignal address of that device (ADR 0011
    /// section 2.6, S2). The way to name a device whose key is known (this
    /// device, a key of a verified `DeviceList`), so no address is rebuilt
    /// from stored text.
    #[must_use]
    pub fn of_device(account_id: &AccountId, device_key: &DeviceAuthPublicKey) -> Self {
        Self {
            account_id: *account_id.as_bytes(),
            device_key_hash: device_key.device_address_hash(),
        }
    }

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

    /// The sender from the canonical text of its address: 64 lower-case hex
    /// digits, a dot, 64 lower-case hex digits (the name the store keeps a
    /// received grant under).
    ///
    /// # Errors
    ///
    /// [`SenderAddressError`] for any other shape, so one address has one name.
    pub fn parse_address(text: &str) -> Result<Self, SenderAddressError> {
        let (account, device) = text.split_once('.').ok_or(SenderAddressError)?;
        Ok(Self {
            account_id: unhex_32(account)?,
            device_key_hash: unhex_32(device)?,
        })
    }

    /// The canonical text of the address, the inverse of
    /// [`GrantSender::parse_address`]: 64 lower-case hex digits, a dot, 64
    /// lower-case hex digits. It is the name the store keeps a received grant
    /// under, so the writer and the reader of the name sit side by side.
    #[must_use]
    pub fn to_address(&self) -> String {
        let hex = |bytes: &[u8; 32]| -> String {
            bytes
                .iter()
                .flat_map(|byte| [hex_digit(byte >> 4), hex_digit(byte & 0x0F)])
                .collect()
        };
        format!("{}.{}", hex(&self.account_id), hex(&self.device_key_hash))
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

// Both parts of an address are 32 bytes, so one reader serves both.
const _: () = assert!(ACCOUNT_ID_LEN == DEVICE_ADDRESS_HASH_LEN);

/// 64 lower-case hex digits as 32 bytes.
fn unhex_32(text: &str) -> Result<[u8; 32], SenderAddressError> {
    let digits = text.as_bytes();
    if digits.len() != 2 * ACCOUNT_ID_LEN {
        return Err(SenderAddressError);
    }
    let mut bytes = [0_u8; ACCOUNT_ID_LEN];
    for (slot, &[high, low]) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
        *slot = (hex_value(high)? << 4) | hex_value(low)?;
    }
    Ok(bytes)
}

/// The value of a lower-case hex digit.
const fn hex_value(digit: u8) -> Result<u8, SenderAddressError> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        _ => Err(SenderAddressError),
    }
}

/// The lower-case hex digit of a nibble (`0..=15`).
fn hex_digit(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        _ => char::from(b'a' + nibble - 10),
    }
}

/// Writes the payload into `plaintext`, which the caller made for exactly the
/// frame this payload ends.
///
/// `total_grant_count` is every grant the device holds, `entries` the ones in
/// this message, already in the strictly ascending order of the payload.
/// `correspondents` are the accepted correspondents the message carries, in
/// strictly ascending order, without the account of this device and at most
/// [`MAX_CARRIED_CORRESPONDENTS`] of them (`plan_grants` makes that list).
///
/// # Errors
///
/// [`ProvisioningError::FrameLengthMismatch`] when the payload passes the room
/// the plaintext was made with (nothing of the entry is written then).
pub fn write_payload(
    plaintext: &mut ProvisioningPlaintext,
    seed: &Seed,
    nonce: &[u8; LINKING_NONCE_BYTES],
    total_grant_count: u32,
    entries: &[CarriedGrant],
    correspondents: &[[u8; ACCOUNT_ID_LEN]],
) -> Result<(), PayloadWriteError> {
    let entry_count =
        u16::try_from(entries.len()).map_err(|_| PayloadWriteError::TooManyEntries)?;
    plaintext.extend_from_slice(&[PROVISIONING_VERSION])?;
    seed.provision_into(plaintext)?;
    plaintext.extend_from_slice(nonce)?;
    plaintext.extend_from_slice(&total_grant_count.to_be_bytes())?;
    plaintext.extend_from_slice(&entry_count.to_be_bytes())?;
    for entry in entries {
        plaintext.extend_from_slice(entry.sender.account_id())?;
        plaintext.extend_from_slice(entry.sender.device_key_hash())?;
        entry.append_to(plaintext)?;
    }
    correspondents::write(plaintext, correspondents)
}

/// Why the payload could not be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PayloadWriteError {
    /// More entries than the two-byte count holds.
    #[error("the provisioning payload has more entries than its count holds")]
    TooManyEntries,
    /// More correspondents than the two-byte count holds.
    #[error("the provisioning payload has more correspondents than its count holds")]
    TooManyCorrespondents,
    /// The plaintext refused a write.
    #[error(transparent)]
    Plaintext(#[from] ProvisioningError),
}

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
    /// The seed, read straight from the plaintext (check N5 belongs to the
    /// caller, who compares the seed's identity with the message's). Inside
    /// this crate only: a front end never holds the seed (spec section 3.2).
    ///
    /// # Errors
    ///
    /// [`SeedError`] unless the 64 bytes are the canonical seed.
    pub(crate) fn seed(&self) -> Result<Seed, SeedError> {
        Seed::from_provisioning(self.seed)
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
fn take_sender(bytes: &[u8]) -> Result<(GrantSender, &[u8]), PayloadError> {
    let (account_id, rest) = take_array::<ACCOUNT_ID_LEN>(bytes)?;
    let (device_key_hash, rest) = take_array::<DEVICE_ADDRESS_HASH_LEN>(rest)?;
    Ok((GrantSender::from_parts(account_id, device_key_hash), rest))
}

#[cfg(test)]
mod tests;
