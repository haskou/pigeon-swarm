// SPDX-License-Identifier: AGPL-3.0-only
//! The refused reply of the linking (ADR 0025 section 9.7): its body, and the
//! check that a padded plaintext is exactly that body.
//!
//! The refused reply carries no key and no grant, so it is the one reply sealed
//! without R3. What makes that safe is here: the seal of the refused reply
//! accepts nothing but the one padded plaintext this module describes. The
//! `pigeon-core` padding layout (plain ratchet, padding version 2) is repeated
//! as the provisioning layout is in `plaintext.rs`.

use super::REFUSED_REPLY_BODY;
use crate::random::padding_fresh::PADDING_FRESH_BYTES;
use crate::secret_payload::SecretPayload;

/// The padding version of a plain ratchet plaintext.
const PADDING_VERSION: u8 = 2;

/// The padded size of the refused reply: the smallest of the padded sizes.
const PADDED_BYTES: usize = 1024;

/// The length of the body, as the padding header writes it (a big-endian
/// `u32`).
const BODY_LENGTH: [u8; 4] = 2_u32.to_be_bytes();

const _: () = assert!(REFUSED_REPLY_BODY.len() == 2);

/// Where the body starts: after the padding version, the length and the fresh
/// bytes.
const BODY_START: usize = 1 + BODY_LENGTH.len() + PADDING_FRESH_BYTES;

/// Whether `padded` is the refused reply: the padding version, the length of
/// [`REFUSED_REPLY_BODY`], any fresh bytes, the body, and zeros up to
/// [`PADDED_BYTES`] bytes.
pub(super) fn is_the_refused_reply(padded: &SecretPayload) -> bool {
    let bytes = padded.bytes_for_content_check();
    let Some((header, rest)) = bytes.split_at_checked(BODY_START) else {
        return false;
    };
    let Some((body, padding)) = rest.split_at_checked(REFUSED_REPLY_BODY.len()) else {
        return false;
    };
    bytes.len() == PADDED_BYTES
        && header.first() == Some(&PADDING_VERSION)
        && header.get(1..=BODY_LENGTH.len()) == Some(&BODY_LENGTH[..])
        && body == REFUSED_REPLY_BODY
        && padding.iter().all(|byte| *byte == 0)
}
