// SPDX-License-Identifier: AGPL-3.0-only
//! The public invitation of the first-contact bootstrap: up to eight node
//! addresses, each pinning the `PeerId` of the node behind it,
//! an expiry and, optionally, the admission token of one of those nodes. It
//! carries no signature (only private-network invitations are signed).
//!
//! One reader, one writer and one text form serve the node (which keeps the
//! entries) and the client (which also uses the token). Every cap is checked before the
//! field it bounds is decoded: the raw text, the payload, the entry count and
//! the entry length. A value parses only in its one canonical form, and a
//! refusal says `not a valid invitation` and never echoes the input.
//!
//! [`holds_invitation_prefix`] is the one rule that finds an invitation where
//! it does not belong (a command line, a setting that names a path).
//!
//! The token is held as [`AdmissionTokenBytes`] and nowhere else. The type has
//! no `Clone`, `PartialEq` or `Serialize`, and its `Debug` shows the number of
//! entries and whether a token is present, never a token byte.

mod entry;
mod error;
mod limits;
mod payload;
mod peer_id;
mod text;
mod write;

use std::fmt;

use zeroize::Zeroizing;

pub use entry::InvitationEntry;
pub use error::InvitationError;
pub use limits::{
    MAX_ENTRIES, MAX_ENTRY_BYTES, MAX_EXPIRY_AHEAD_MS, MAX_PAYLOAD_BYTES, MAX_TEXT_BYTES,
};
pub use peer_id::{ED25519_KEY_BYTES, PEER_ID_BYTES, ed25519_key_of_peer_id};
pub use text::holds_invitation_prefix;

use crate::mailbox_v1::AdmissionTokenBytes;

/// A parsed public invitation.
pub struct Invitation {
    expires_at_ms: u64,
    token: Option<AdmissionTokenBytes>,
    /// The index in `entries` of the node that issued the token; present
    /// exactly when `token` is, and below `entries.len()`.
    issuer: Option<usize>,
    entries: Vec<InvitationEntry>,
}

impl Invitation {
    /// Reads the invitation in `input` (its text form, as it came from a file,
    /// a pipe or a QR scan) at `now_ms`, Unix milliseconds.
    ///
    /// The invitation is valid while `now_ms < expires_at_ms`, and its expiry
    /// is at most [`MAX_EXPIRY_AHEAD_MS`] after `now_ms`.
    ///
    /// # Errors
    /// [`InvitationError`], whose text never shows the input: a cap, the
    /// canonical form, the shape and address class of an entry, or the expiry.
    pub fn parse(input: &[u8], now_ms: u64) -> Result<Self, InvitationError> {
        let payload = text::payload_of(input)?;
        let invitation = payload::parse(&payload)?;
        invitation.check_expiry(now_ms)?;
        Ok(invitation)
    }

    fn check_expiry(&self, now_ms: u64) -> Result<(), InvitationError> {
        if self.expires_at_ms <= now_ms {
            Err(InvitationError::Expired)
        } else if self.expires_at_ms > now_ms.saturating_add(MAX_EXPIRY_AHEAD_MS) {
            Err(InvitationError::ExpiresTooFar)
        } else {
            Ok(())
        }
    }

    /// The invitation of `entries`, valid before `expires_at_ms` (Unix
    /// milliseconds), with the admission token and the index in `entries` of
    /// the node that issued it when there is one.
    ///
    /// `entries` must already be in the order of the text: strictly ascending
    /// bytewise, so one set has one list; the writer never sorts, so the issuer
    /// index means what the caller meant. The expiry is not judged here, only
    /// by the reader against its clock.
    ///
    /// # Errors
    /// [`InvitationError::EntryCount`] for no entry or more than
    /// [`MAX_ENTRIES`]; [`InvitationError::Malformed`] for entries that are not
    /// strictly ascending or an issuer index that is not below the count.
    pub fn new(
        expires_at_ms: u64,
        token: Option<(AdmissionTokenBytes, usize)>,
        entries: Vec<InvitationEntry>,
    ) -> Result<Self, InvitationError> {
        Self::check_count(entries.len())?;
        if entries
            .windows(2)
            .any(|pair| pair[0].as_ref() >= pair[1].as_ref())
        {
            return Err(InvitationError::Malformed);
        }
        let (token, issuer) = match token {
            Some((token, issuer)) if issuer < entries.len() => (Some(token), Some(issuer)),
            Some(_) => return Err(InvitationError::Malformed),
            None => (None, None),
        };
        Ok(Self {
            expires_at_ms,
            token,
            issuer,
            entries,
        })
    }

    /// The entry count rule, held here for the constructor and for the reader,
    /// which runs it on the count byte before it decodes an entry.
    fn check_count(count: usize) -> Result<(), InvitationError> {
        if (1..=MAX_ENTRIES).contains(&count) {
            Ok(())
        } else {
            Err(InvitationError::EntryCount)
        }
    }

    /// The text form, also the content of the QR code: what [`Self::parse`]
    /// reads. It holds the token when there is one, so the buffer is wiped on
    /// drop; a copy the caller makes is the caller's.
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        write::text_of(&write::payload_of(self))
    }

    /// The expiry, Unix milliseconds: the invitation is valid before it.
    #[must_use]
    pub const fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// The address entries, 1 to [`MAX_ENTRIES`], strictly ascending.
    #[must_use]
    pub fn entries(&self) -> &[InvitationEntry] {
        &self.entries
    }

    /// The entry of the node that issued the token, when there is a token.
    #[must_use]
    pub fn issuer(&self) -> Option<&InvitationEntry> {
        self.entries.get(self.issuer?)
    }

    /// The admission token, when the invitation was made with one.
    #[must_use]
    pub const fn admission_token(&self) -> Option<&AdmissionTokenBytes> {
        self.token.as_ref()
    }

    /// The entries only: the token wipes itself as the rest drops.
    #[must_use]
    pub fn into_entries(self) -> Vec<InvitationEntry> {
        self.entries
    }
}

impl fmt::Debug for Invitation {
    /// Shows the number of entries and whether a token is present, never a
    /// token byte.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Invitation")
            .field("entries", &self.entries.len())
            .field("has_admission_token", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod debug_tests;
#[cfg(test)]
mod peer_id_tests;
#[cfg(test)]
mod prefix_tests;
#[cfg(test)]
mod shape_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod write_tests;
