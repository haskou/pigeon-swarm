// SPDX-License-Identifier: AGPL-3.0-only
//! The one error type of this crate's shared identifiers: why a length from
//! the wire was rejected.
//!
//! Its own module so that [`crate::challenge`] and [`crate::mailbox_id`] can
//! both use it without importing each other. The public path is
//! [`crate::mailbox_id::ProtoError`]. The validated messages of
//! `/pigeon/mailbox/1` have their own error, `MailboxV1Error`.

use crate::limits::{CHALLENGE_NONCE_BYTES, MAILBOX_ID_BYTES};

/// Why an identifier from the wire was rejected. Never carries message content.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtoError {
    /// `mailbox_id` is not exactly 32 bytes.
    #[error("mailbox id must be {MAILBOX_ID_BYTES} bytes, got {0}")]
    InvalidMailboxId(usize),
    /// A challenge nonce is not exactly 32 bytes.
    #[error("challenge nonce must be {CHALLENGE_NONCE_BYTES} bytes, got {0}")]
    InvalidChallengeNonce(usize),
}
