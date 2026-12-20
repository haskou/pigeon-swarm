// SPDX-License-Identifier: AGPL-3.0-only
//! The writer of an invitation: the payload of [`super::payload`] and the text
//! of [`super::text`], byte for byte what the reader accepts.
//!
//! The payload may hold the admission token, so its buffer and the text are
//! wiped on drop and allocated once at their final size.

use zeroize::Zeroizing;

use super::{
    Invitation,
    limits::{EXPIRES_BYTES, NO_TOKEN, PREFIX, VERSION, WITH_TOKEN},
};
use crate::crockford;

/// The payload bytes of `invitation`, in the fixed order of the reader.
pub(super) fn payload_of(invitation: &Invitation) -> Zeroizing<Vec<u8>> {
    let mut payload = Zeroizing::new(Vec::with_capacity(payload_len(invitation)));
    payload.push(VERSION);
    payload.extend_from_slice(&invitation.expires_at_ms.to_be_bytes());
    match (&invitation.token, invitation.issuer) {
        (Some(token), Some(issuer)) => {
            payload.push(WITH_TOKEN);
            payload.extend_from_slice(token.as_wire_bytes());
            // The issuer index is below the count, which is at most 8.
            payload.push(u8::try_from(issuer).unwrap_or(u8::MAX));
        }
        _ => payload.push(NO_TOKEN),
    }
    payload.push(u8::try_from(invitation.entries.len()).unwrap_or(u8::MAX));
    for entry in &invitation.entries {
        let bytes = entry.as_ref();
        payload.push(u8::try_from(bytes.len()).unwrap_or(u8::MAX));
        payload.extend_from_slice(bytes);
    }
    payload
}

/// The exact length of the payload, so the buffer is never regrown.
fn payload_len(invitation: &Invitation) -> usize {
    let token = invitation
        .token
        .as_ref()
        .map_or(0, |token| token.as_wire_bytes().len() + 1);
    let entries: usize = invitation
        .entries
        .iter()
        .map(|entry| 1 + entry.as_ref().len())
        .sum();
    // Version, expiry, token flag, [token, issuer], count, entries.
    1 + EXPIRES_BYTES + 1 + token + 1 + entries
}

/// `PIGEON://INVITE/` and the Crockford base32 of `payload`, upper case, no
/// separators.
pub(super) fn text_of(payload: &[u8]) -> Zeroizing<String> {
    let symbols = crockford::encode(payload);
    let mut text = Zeroizing::new(String::with_capacity(PREFIX.len() + symbols.len()));
    text.push_str(PREFIX);
    text.push_str(&symbols);
    text
}
