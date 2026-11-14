// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents section of the provisioning payload (spec
//! section 3.8.7, ADR 0025 section 2.8.2): the accounts the existing device
//! accepted (ADR 0021 section 2.5), which the new device stores at activation
//! so that it can answer them like the device that linked it.
//!
//! ```text
//! u16 correspondent_count || correspondent_count x account_id (32)
//! ```
//!
//! The section is the last field of the payload. Every integer is big-endian.
//! There is one encoding: the entries are in strictly ascending byte order,
//! none of them is the sender's own account, the count is at most
//! [`MAX_CARRIED_CORRESPONDENTS`], and no byte follows.
//!
//! The reader sees untrusted bytes (checks N3 run before N5 binds the seed), so
//! it bounds the count and compares it with the bytes left before it slices or
//! allocates: a junk provisioning costs one `u16` read, two comparisons and at
//! most 16 116 comparisons of 32 bytes (two per entry, at most
//! [`MAX_CARRIED_CORRESPONDENTS`] entries), no hash and no
//! curve work. The entries are account ids, never keys, so no entry needs a
//! curve check.
//!
//! The set is the user's contact graph: the holders have no `Debug`, `Display`
//! or `Serialize`, errors carry no byte of it, and the owned copy the reader
//! hands out is wiped on drop.

use pigeon_core::frame::FRAME_OVERHEAD_BYTES;
use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    session::linking::plaintext::{MAX_PROVISIONING_FRAME_BYTES, ProvisioningPlaintext},
};
use zeroize::Zeroizing;

use super::{PAYLOAD_HEADER_BYTES, PayloadError, PayloadWriteError, take_array};

/// The bytes of the correspondent count.
pub const CORRESPONDENT_COUNT_BYTES: usize = 2;

/// The most correspondents any payload can carry: what the room of the 256 KiB
/// bucket holds after the frame without its records, the payload header and
/// the count (spec section 3.8.7, "Room"; ADR 0025 section 2.8.2). Derived, not
/// chosen: a larger count cannot fit even with two empty records, so the
/// reader refuses it before it reads an entry.
pub const MAX_CARRIED_CORRESPONDENTS: usize = (MAX_PROVISIONING_FRAME_BYTES
    - FRAME_OVERHEAD_BYTES
    - PAYLOAD_HEADER_BYTES
    - CORRESPONDENT_COUNT_BYTES)
    / ACCOUNT_ID_LEN;

// The count is a `u16`, so the bound must fit it.
const _: () = assert!(MAX_CARRIED_CORRESPONDENTS <= u16::MAX as usize);

/// The accounts a reader got, in the payload's strictly ascending order. Wiped
/// on drop; the holders of it have no `Debug`, `Display` or `Serialize`.
pub type CarriedAccounts = Zeroizing<Vec<[u8; ACCOUNT_ID_LEN]>>;

/// Writes the section for `accounts`, which the caller has put in strictly
/// ascending order, without the sender's own account and with at most
/// [`MAX_CARRIED_CORRESPONDENTS`] entries (`plan_grants` makes that list).
///
/// # Errors
///
/// [`PayloadWriteError::TooManyCorrespondents`] past what the two-byte count
/// holds; [`PayloadWriteError::Plaintext`] when the room of the plaintext is
/// passed.
pub(super) fn write(
    plaintext: &mut ProvisioningPlaintext,
    accounts: &[[u8; ACCOUNT_ID_LEN]],
) -> Result<(), PayloadWriteError> {
    let count =
        u16::try_from(accounts.len()).map_err(|_| PayloadWriteError::TooManyCorrespondents)?;
    plaintext.extend_from_slice(&count.to_be_bytes())?;
    for account in accounts {
        plaintext.extend_from_slice(account)?;
    }
    Ok(())
}

/// Reads the section strictly from `rest`, the bytes after the last grant
/// entry, for a payload whose frame `sender` sent.
///
/// The order of the checks is the order of the rule: the count against the
/// bound, then against the bytes left, both before any slice or allocation;
/// then each entry against its predecessor and against the sender; then the
/// end of the payload.
///
/// # Errors
///
/// [`PayloadError::Truncated`] for a missing count or a count past the bytes
/// left; [`PayloadError::TooManyCorrespondents`] for a count above the bound;
/// [`PayloadError::CorrespondentsNotAscending`];
/// [`PayloadError::CorrespondentIsSender`]; [`PayloadError::TrailingBytes`].
pub(super) fn read(rest: &[u8], sender: &AccountId) -> Result<CarriedAccounts, PayloadError> {
    let (count, rest) = take_array::<CORRESPONDENT_COUNT_BYTES>(rest)?;
    let count = usize::from(u16::from_be_bytes(count));
    if count > MAX_CARRIED_CORRESPONDENTS {
        return Err(PayloadError::TooManyCorrespondents);
    }
    // `count` is at most `MAX_CARRIED_CORRESPONDENTS`, so the product fits.
    let (entries, after) = rest
        .split_at_checked(count * ACCOUNT_ID_LEN)
        .ok_or(PayloadError::Truncated)?;
    let mut accounts: CarriedAccounts = Zeroizing::new(Vec::with_capacity(count));
    for entry in entries.as_chunks::<ACCOUNT_ID_LEN>().0 {
        if accounts.last().is_some_and(|previous| previous >= entry) {
            return Err(PayloadError::CorrespondentsNotAscending);
        }
        if entry == sender.as_bytes() {
            return Err(PayloadError::CorrespondentIsSender);
        }
        accounts.push(*entry);
    }
    if !after.is_empty() {
        return Err(PayloadError::TrailingBytes);
    }
    Ok(accounts)
}
