// SPDX-License-Identifier: AGPL-3.0-only
//! The [`DevicePurge`] of the intro queues (ADR 0021 section 2.6: a key that
//! stops being the active holder of its id loses its intro queue) and the one
//! hook that runs it together with the bundle purge.

use std::sync::{Arc, OnceLock};

use pigeon_crypto::{account::AccountId, device::DeviceId, device_auth::DeviceAuthPublicKey};
use pigeon_platform::error_chain::chain_text;

use super::service::IntroService;
use crate::records::{
    RecordStoreError,
    bundle::BundlePurge,
    device_list::{DevicePurge, PurgeScope},
};

/// Purges the intro queue of a device whose key changed. It uses the intro
/// store's own connection, not the lent transaction: deleting a queue twice, or
/// when the join then rolls back, only costs unread first messages.
///
/// It also runs after the join committed ([`DevicePurge::purged`]), to delete
/// what a `PutIntro` stored in the window between the purge inside the
/// transaction and the commit: that write checked the old join, which still
/// held the old key as the active holder.
pub struct IntroPurge {
    service: Arc<IntroService>,
}

impl IntroPurge {
    /// A purge hook over `service`.
    #[must_use]
    pub const fn new(service: Arc<IntroService>) -> Self {
        Self { service }
    }
}

impl DevicePurge for IntroPurge {
    fn purge(
        &self,
        _scope: &PurgeScope<'_>,
        account_id: &AccountId,
        device_id: DeviceId,
        _key: &DeviceAuthPublicKey,
    ) -> Result<(), RecordStoreError> {
        self.service
            .purge_device(account_id.as_bytes(), device_id.get())
            .map(|_| ())
            .map_err(|error| RecordStoreError::Collaborator(Box::new(error)))
    }

    fn purged(&self, account_id: &AccountId, device_id: DeviceId, _key: &DeviceAuthPublicKey) {
        // The join is durable and cannot be undone: a failure is logged for the
        // operator, with no account, device or key (the link is private).
        if let Err(error) = self
            .service
            .purge_device(account_id.as_bytes(), device_id.get())
        {
            tracing::error!(error = %chain_text(&error), "the intro purge after a device list commit failed");
        }
    }
}

/// The single purge hook of the `DeviceList` store: the bundle and prekey pool
/// of a revoked key, and its intro queue, in that order, inside the join's
/// transaction; then the intro queue again after the commit.
///
/// The intro service needs the directory stores to know its custodians, and the
/// `DeviceList` store needs this hook when it opens, so the intro half is
/// bound afterwards ([`CombinedPurge::bind_intro`]). Until it is bound this
/// node serves no intro queue, so there is nothing to purge and the hook only
/// removes the bundle.
#[derive(Default)]
pub struct CombinedPurge {
    bundle: BundlePurge,
    intro: OnceLock<IntroPurge>,
}

/// The intro half of a [`CombinedPurge`] was already bound.
#[derive(Debug, thiserror::Error)]
#[error("the intro purge is already bound")]
pub struct IntroPurgeAlreadyBound;

impl CombinedPurge {
    /// A hook that purges bundles only, until [`CombinedPurge::bind_intro`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the intro queues of `service` to the hook. From now on every key
    /// that stops being the active holder loses its queue.
    ///
    /// # Errors
    /// [`IntroPurgeAlreadyBound`] when a service was bound before.
    pub fn bind_intro(&self, service: Arc<IntroService>) -> Result<(), IntroPurgeAlreadyBound> {
        self.intro
            .set(IntroPurge::new(service))
            .map_err(|_| IntroPurgeAlreadyBound)
    }
}

impl DevicePurge for CombinedPurge {
    fn purge(
        &self,
        scope: &PurgeScope<'_>,
        account_id: &AccountId,
        device_id: DeviceId,
        key: &DeviceAuthPublicKey,
    ) -> Result<(), RecordStoreError> {
        self.bundle.purge(scope, account_id, device_id, key)?;
        match self.intro.get() {
            Some(intro) => intro.purge(scope, account_id, device_id, key),
            None => Ok(()),
        }
    }

    fn purged(&self, account_id: &AccountId, device_id: DeviceId, key: &DeviceAuthPublicKey) {
        self.bundle.purged(account_id, device_id, key);
        if let Some(intro) = self.intro.get() {
            intro.purged(account_id, device_id, key);
        }
    }
}
