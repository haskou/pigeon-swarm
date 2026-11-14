// SPDX-License-Identifier: AGPL-3.0-only
//! The normal handler of a blob the linking state left alone, behind a seam.
//!
//! [`Receiver`](super::Receiver) gives every blob of either source to the
//! linking state first (rule A1 of ADR 0025 section 2.8.4) and only then to the
//! handler. The seam exists so that a test can see which blobs reach the handler
//! and from which source: the blob that matters, a first message from the
//! temporary identity, can only be sealed with that identity's private key, which
//! no caller of the SDK holds, so the order cannot be proven with a message the
//! real inbox would open (PS-735). The production handler is
//! [`ProfileOpens`], over `ProfileInbox::open`.

use pigeon_core::{account::Account, payload::BlobSource};

use crate::profile::{ProfileInbox, ReceiveError, Received};

/// Opens one blob of `source` as a message.
pub(crate) trait Opens {
    /// What `blob` came to for `account`: its text, or a control message.
    ///
    /// # Errors
    /// [`ReceiveError`] for a blob that does not open.
    fn open(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Received, ReceiveError>;
}

/// The production handler: the inbox of the profile.
pub(crate) struct ProfileOpens<'profile>(ProfileInbox<'profile>);

impl<'profile> ProfileOpens<'profile> {
    /// A handler over `inbox`.
    pub(crate) const fn new(inbox: ProfileInbox<'profile>) -> Self {
        Self(inbox)
    }
}

impl Opens for ProfileOpens<'_> {
    fn open(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Received, ReceiveError> {
        self.0.open_from(account, blob, source)
    }
}
