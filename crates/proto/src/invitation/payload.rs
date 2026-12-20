// SPDX-License-Identifier: AGPL-3.0-only
//! The binary payload of an invitation, in a fixed order with fixed widths and
//! no byte after the last entry:
//!
//! `version u8 = 1 | expires_at_ms u64 BE | token_flag u8 | [token 32 | issuer
//! u8] | count u8 | count x (len u8 | entry)`
//!
//! The count and every entry length are checked against their caps before the
//! entries are decoded, so a hostile count or length costs nothing. The entries
//! are strictly ascending bytewise: one set has one list.

use super::{
    Invitation, InvitationError,
    entry::InvitationEntry,
    limits::{MAX_ENTRIES, MAX_ENTRY_BYTES, NO_TOKEN, VERSION, WITH_TOKEN},
};
use crate::mailbox_v1::{AdmissionTokenBytes, limits::ADMISSION_TOKEN_BYTES};

/// A cursor over the payload: every read either has its bytes or refuses.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], InvitationError> {
        let (head, rest) = self
            .0
            .split_at_checked(length)
            .ok_or(InvitationError::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, InvitationError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(InvitationError::Malformed)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The invitation `payload` holds, before the expiry is judged against a
/// clock.
pub(super) fn parse(payload: &[u8]) -> Result<Invitation, InvitationError> {
    let mut reader = Reader(payload);
    if reader.byte()? != VERSION {
        return Err(InvitationError::Malformed);
    }
    let expires_at_ms = u64::from_be_bytes(
        reader
            .take(super::limits::EXPIRES_BYTES)?
            .try_into()
            .map_err(|_| InvitationError::Malformed)?,
    );
    let (token, issuer) = read_token(&mut reader)?;
    let count = usize::from(reader.byte()?);
    if count == 0 || count > MAX_ENTRIES {
        return Err(InvitationError::EntryCount);
    }
    if issuer.is_some_and(|index| index >= count) {
        return Err(InvitationError::Malformed);
    }
    let entries = read_entries(&mut reader, count)?;
    if !reader.is_empty() {
        return Err(InvitationError::Malformed);
    }
    Ok(Invitation {
        expires_at_ms,
        token,
        issuer,
        entries,
    })
}

/// The token and the index of its issuer, when `token_flag` says there is one.
fn read_token(
    reader: &mut Reader<'_>,
) -> Result<(Option<AdmissionTokenBytes>, Option<usize>), InvitationError> {
    match reader.byte()? {
        NO_TOKEN => Ok((None, None)),
        WITH_TOKEN => {
            let bytes: &[u8; ADMISSION_TOKEN_BYTES] = reader
                .take(ADMISSION_TOKEN_BYTES)?
                .try_into()
                .map_err(|_| InvitationError::Malformed)?;
            let token = AdmissionTokenBytes::from_array(bytes);
            Ok((Some(token), Some(usize::from(reader.byte()?))))
        }
        _ => Err(InvitationError::Malformed),
    }
}

/// The `count` entries, each shaped and in strictly ascending order.
fn read_entries(
    reader: &mut Reader<'_>,
    count: usize,
) -> Result<Vec<InvitationEntry>, InvitationError> {
    let mut entries: Vec<InvitationEntry> = Vec::with_capacity(count);
    for _ in 0..count {
        let length = usize::from(reader.byte()?);
        if length > MAX_ENTRY_BYTES {
            return Err(InvitationError::EntryTooLong);
        }
        let entry = InvitationEntry::from_bytes(reader.take(length)?)?;
        if entries
            .last()
            .is_some_and(|previous| previous.as_ref() >= entry.as_ref())
        {
            return Err(InvitationError::Malformed);
        }
        entries.push(entry);
    }
    Ok(entries)
}
