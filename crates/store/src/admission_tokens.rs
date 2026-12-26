// SPDX-License-Identifier: AGPL-3.0-only
//! The record of an admission token this device holds until the node it was
//! issued by spends it (ADR 0021 section 2.3.1, "Registration (values and
//! rules)").
//!
//! One record per network and issuer, named
//! `admission.token.v1.<network hex>.<issuer hex>`; a new invitation for the
//! same pair replaces it in the transaction that writes it. The value is the
//! format byte, the expiry (`u64`, big endian), the 64 lower-case digits of
//! the printed token, the entry count (1 to 8) and the issuer's address
//! entries, each behind a length byte (1 to 64), in the order of the
//! invitation: at most [`MAX_RECORD_BYTES`]. The entries are not secret; they
//! stay so a retry reaches the issuer without the invitation file.
//!
//! The token is a bearer secret kept in `SQLCipher` only (no seal under the
//! root key). Every buffer that holds its text is wiped on drop, a read opens
//! the exact computed length, and a record that is not exactly what this
//! module writes is refused whole with an error that names no record, network,
//! node, entry or token ([`MailboxError::AdmissionTokenMalformed`]). The sweep
//! of [`discard_expired`] deletes such a record too, so one damaged record
//! never stops a messenger start or a registration.

use pigeon_core::record::{LayoutError, RecordReader};
use pigeon_crypto::admission_token::{ADMISSION_TOKEN_PRINTED_LEN, AdmissionToken};
use pigeon_crypto::hex;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::invitation::{
    Invitation, InvitationEntry, MAX_ENTRIES, MAX_ENTRY_BYTES, PEER_ID_BYTES,
};
use zeroize::Zeroizing;

use crate::database::{Database, RawRecords, Transaction, range_of_prefix};
use crate::error::{MailboxError, StoreError};
use crate::mailbox_names::{FORMAT, network_hex};

/// The prefix of the name of a record; the network id in hex, a dot and the
/// issuer's `PeerId` in hex follow.
const NAME_PREFIX: &str = "admission.token.v1.";
/// Bytes of the expiry, `u64` big endian.
const EXPIRY_LEN: usize = 8;
/// Bytes of the count and of the length byte before an entry.
const LENGTH_BYTE: usize = 1;
/// Bytes before the entries: format, expiry, printed token and count.
const FIXED_LEN: usize = 1 + EXPIRY_LEN + ADMISSION_TOKEN_PRINTED_LEN + LENGTH_BYTE;

/// Bytes of the longest record: the fixed part and eight entries of the
/// longest shape, each behind its length byte.
pub const MAX_RECORD_BYTES: usize = FIXED_LEN + MAX_ENTRIES * (LENGTH_BYTE + MAX_ENTRY_BYTES);

const _: () = assert!(MAX_RECORD_BYTES == 594);

/// An admission token with the node that issued it, its expiry and the
/// addresses of that node. Made by [`HeldAdmission::new`] or read by [`load`];
/// the entries are 1 to 8, strictly ascending, all of one `PeerId`.
///
/// It holds a secret, so it has no `Debug`, `Display`, `Clone` or `Serialize`;
/// the token wipes itself on drop.
pub struct HeldAdmission {
    expires_at_ms: u64,
    token: AdmissionToken,
    entries: Vec<InvitationEntry>,
    issuer: [u8; PEER_ID_BYTES],
}

impl HeldAdmission {
    /// The held token `token` that expires at `expires_at_ms` (Unix
    /// milliseconds), issued by the node every entry of `entries` names.
    ///
    /// # Errors
    /// [`MailboxError::AdmissionTokenMalformed`] for entries that
    /// [`Invitation::new`] refuses (none, more than eight, or not strictly
    /// ascending byte for byte: the order of an invitation) and for entries
    /// that name more than one `PeerId`.
    pub fn new(
        expires_at_ms: u64,
        token: AdmissionToken,
        entries: Vec<InvitationEntry>,
    ) -> Result<Self, StoreError> {
        // The count and the order are the rules of the invitation, judged once
        // by its constructor.
        let entries = Invitation::new(expires_at_ms, None, entries)
            .map_err(|_| malformed())?
            .into_entries();
        let issuer = *entries.first().ok_or_else(malformed)?.peer_id_bytes();
        if entries.iter().any(|entry| *entry.peer_id_bytes() != issuer) {
            return Err(malformed());
        }
        Ok(Self {
            expires_at_ms,
            token,
            entries,
            issuer,
        })
    }

    /// The held token `token` of `invitation`: the invitation's expiry, and
    /// those of its entries that name the node it lists as the issuer, in its
    /// order. `token` is the one the caller read from the invitation.
    ///
    /// # Errors
    /// [`MailboxError::AdmissionTokenMalformed`] for an invitation that names
    /// no issuer.
    pub fn of_invitation(
        invitation: &Invitation,
        token: AdmissionToken,
    ) -> Result<Self, StoreError> {
        let issuer = *invitation.issuer().ok_or_else(malformed)?.peer_id_bytes();
        let entries = invitation
            .entries()
            .iter()
            .filter(|entry| *entry.peer_id_bytes() == issuer)
            .cloned()
            .collect();
        Self::new(invitation.expires_at_ms(), token, entries)
    }

    /// The `PeerId` bytes of the node that issued the token: what every entry
    /// ends in.
    #[must_use]
    pub const fn issuer(&self) -> &[u8] {
        &self.issuer
    }

    /// When the token expires, Unix milliseconds: from this time on it is
    /// deleted unused.
    #[must_use]
    pub const fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// The token.
    #[must_use]
    pub const fn token(&self) -> &AdmissionToken {
        &self.token
    }

    /// The addresses of the issuer, in the order of the invitation.
    #[must_use]
    pub fn entries(&self) -> &[InvitationEntry] {
        &self.entries
    }
}

/// The record refusal: one error, whatever is wrong, with no data.
const fn malformed() -> StoreError {
    StoreError::Mailbox(MailboxError::AdmissionTokenMalformed)
}

/// Every layout refusal is the one malformed error.
const fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// The name of the record of `network` and the node of `issuer`.
fn record_name(network: &NetworkId, issuer: &[u8]) -> String {
    network_prefix(network) + &hex::encode(issuer)
}

/// The start of the name of every record of `network`. It ends in a dot, which hex has not, so no
/// other network starts with it.
fn network_prefix(network: &NetworkId) -> String {
    format!("{NAME_PREFIX}{}.", network_hex(network))
}

/// Writes `held` as the record of `network` and its issuer, replacing the one
/// there, inside `transaction`: the old token is gone as the new one is
/// stored, or neither change is.
///
/// # Errors
/// [`StoreError::BackendFault`] and the other errors of a write.
pub fn keep_in(
    transaction: &Transaction<'_>,
    network: &NetworkId,
    held: &HeldAdmission,
) -> Result<(), StoreError> {
    let value = encode(held)?;
    RawRecords::put(transaction, &record_name(network, held.issuer()), &value)
}

/// The value of `held`, in a buffer that is wiped when it drops.
fn encode(held: &HeldAdmission) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_RECORD_BYTES));
    out.push(FORMAT);
    out.extend(held.expires_at_ms.to_be_bytes());
    out.extend(held.token.to_printed().as_bytes());
    out.push(u8::try_from(held.entries.len()).map_err(|_| malformed())?);
    for entry in &held.entries {
        let bytes = entry.as_ref();
        out.push(u8::try_from(bytes.len()).map_err(|_| malformed())?);
        out.extend(bytes);
    }
    Ok(out)
}

/// The token held for `network` and the node of `issuer`, or `None` when none
/// is. Does not look at the expiry: the caller decides with its clock.
///
/// # Errors
/// [`MailboxError::AdmissionTokenMalformed`] when the record is not exactly
/// what [`keep_in`] writes, or its entries name another node than `issuer`;
/// [`StoreError::BackendFault`].
pub fn load(
    database: &Database,
    network: &NetworkId,
    issuer: &[u8],
) -> Result<Option<HeldAdmission>, StoreError> {
    let Some(stored) = database.get(&record_name(network, issuer))? else {
        return Ok(None);
    };
    decode(&stored, issuer).map(Some)
}

/// The record in `stored`, as it was written for `issuer`.
fn decode(stored: &[u8], issuer: &[u8]) -> Result<HeldAdmission, StoreError> {
    let held = decode_whole(stored)?;
    if held.issuer() == issuer {
        Ok(held)
    } else {
        Err(malformed())
    }
}

/// The record in `stored`, exactly as [`keep_in`] writes it, whichever node it names.
fn decode_whole(stored: &[u8]) -> Result<HeldAdmission, StoreError> {
    let length = exact_length(stored)?;
    let mut reader = RecordReader::open_exact(stored, FORMAT, length).map_err(layout)?;
    let expires_at_ms = reader.u64().map_err(layout)?;
    let printed = reader.take(ADMISSION_TOKEN_PRINTED_LEN).map_err(layout)?;
    let token = std::str::from_utf8(printed)
        .ok()
        .and_then(|text| AdmissionToken::from_printed(text).ok())
        .ok_or_else(malformed)?;
    let count = usize::from(reader.u8().map_err(layout)?);
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let bytes = reader.prefixed_u8().map_err(layout)?;
        entries.push(InvitationEntry::from_bytes(bytes).map_err(|_| malformed())?);
    }
    reader.finish().map_err(layout)?;
    HeldAdmission::new(expires_at_ms, token, entries)
}

/// The length the record in `stored` must have, from its count and the length
/// byte of each entry, so the read opens exactly that many bytes.
fn exact_length(stored: &[u8]) -> Result<usize, StoreError> {
    let mut reader = RecordReader::open(stored, FORMAT).map_err(layout)?;
    reader.u64().map_err(layout)?;
    reader.take(ADMISSION_TOKEN_PRINTED_LEN).map_err(layout)?;
    let count = usize::from(reader.u8().map_err(layout)?);
    if !(1..=MAX_ENTRIES).contains(&count) {
        return Err(malformed());
    }
    let mut length = FIXED_LEN;
    for _ in 0..count {
        let entry = reader.prefixed_u8().map_err(layout)?;
        if !(1..=MAX_ENTRY_BYTES).contains(&entry.len()) {
            return Err(malformed());
        }
        length += LENGTH_BYTE + entry.len();
    }
    Ok(length)
}

/// Removes the record of `network` and the node of `issuer` inside
/// `transaction`; `true` when one was there.
///
/// # Errors
/// [`StoreError::BackendFault`] and the other errors of a delete.
pub fn discard_in(
    transaction: &Transaction<'_>,
    network: &NetworkId,
    issuer: &[u8],
) -> Result<bool, StoreError> {
    transaction.delete(&record_name(network, issuer))
}

/// Removes every record of `network`, whoever issued it and whatever it holds.
pub(crate) fn discard_network_in(
    transaction: &Transaction<'_>,
    network: &NetworkId,
) -> Result<(), StoreError> {
    let (first, end) = range_of_prefix(&network_prefix(network));
    transaction.delete_name_range(&first, &end).map(drop)
}

/// Removes, in one transaction, every record that expires at or before
/// `now_ms` and every record that [`load`] would refuse (a record that is not
/// exactly what [`keep_in`] writes, or whose name is not the node its entries
/// name): a refused record can never be sent, so deleting it loses nothing, and
/// one damaged record cannot stop the sweep that runs before every use. Returns
/// how many it removed.
///
/// # Errors
/// [`StoreError::BackendFault`].
pub fn discard_expired(database: &Database, now_ms: u64) -> Result<usize, StoreError> {
    database.transaction(|transaction| {
        let mut removed = 0;
        for name in RawRecords::names_with_prefix(transaction, NAME_PREFIX)? {
            let Some(stored) = transaction.get(&name)? else {
                continue;
            };
            let keep = decode_whole(&stored).is_ok_and(|held| {
                name.ends_with(&format!(".{}", hex::encode(held.issuer())))
                    && held.expires_at_ms() > now_ms
            });
            if !keep {
                removed += usize::from(transaction.delete(&name)?);
            }
        }
        Ok(removed)
    })
}

#[cfg(test)]
mod invitation_tests;
#[cfg(test)]
mod tests;
