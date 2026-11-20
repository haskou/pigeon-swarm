// SPDX-License-Identifier: AGPL-3.0-only
//! Step 3 of the decrypt-then-bind list (spec section 3.11.3; ADR 0011 section
//! 2.6), for a contact and for a sibling device of the own account alike: the
//! receiving side of the profile is set up once and the blob is opened into an
//! unbound first message, with nothing written. The module documentation of
//! [`super`] gives the order.

use std::sync::Arc;

use pigeon_core::{
    account::Account,
    error::CoreError,
    inbox::{Inbox, PendingFirstMessage, ReceivingDevice},
};
use pigeon_crypto::{identity_records::device_list::RemoteDevice, session::stored::StoredSessions};
use pigeon_store::{seen_base_keys::SeenBaseKeyTable, sessions::SessionTable};

use super::{Failure, ProfileInbox};

impl ProfileInbox<'_> {
    /// Opens the session-starting `blob` on copies with the identity, the keys
    /// and the device key of `account`, the stored sessions and the seen base
    /// keys of the profile, and hands the pending message to `then`.
    /// `provisional` is the holder of the claimed device id the caller already
    /// knows, if any.
    ///
    /// The pending message borrows what this function builds, so the rest of
    /// the open (accept, bind) runs inside `then` and returns what the commit
    /// needs; the commit itself runs after this returns, on the inbox.
    ///
    /// # Errors
    /// The failure of the keys or of the open (the inbox is intact: nothing was
    /// changed), or the failure `then` returns.
    pub(super) fn with_pending_first_message<T>(
        &self,
        inbox: &Inbox,
        account: &Account,
        blob: &[u8],
        provisional: Option<&RemoteDevice>,
        then: impl FnOnce(PendingFirstMessage<'_>) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let identity = account.identity().map_err(CoreError::from)?;
        let own_keys = account.keys()?;
        let device_key = self
            .profile
            .device()
            .auth_key()
            .public_key()
            .map_err(CoreError::from)?;
        let table = SessionTable::new(&self.profile.database);
        let held_sessions = StoredSessions::new(
            &identity,
            own_keys,
            self.profile.device_id,
            self.profile.device.registration_id(),
            &table,
            Arc::clone(&self.clock),
        );
        let seen = SeenBaseKeyTable::new(&self.profile.database);
        let receiver = ReceivingDevice::new(&identity, own_keys, device_key);
        let pending =
            inbox.begin_first_message(&receiver, blob, provisional, &held_sessions, &seen)?;
        then(pending)
    }
}
