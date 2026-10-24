// SPDX-License-Identifier: AGPL-3.0-only
//! The [`DevicePurge`] of the intro queues (ADR 0021 section 2.6: a key that
//! stops being the active holder of its id loses its intro queue).

use std::sync::Arc;

use pigeon_crypto::{account::AccountId, device::DeviceId, device_auth::DeviceAuthPublicKey};

use super::service::IntroService;
use crate::records::{
    RecordStoreError,
    device_list::{DevicePurge, PurgeScope},
};

/// Purges the intro queue of a device whose key changed. It uses the intro
/// store's own connection, not the lent transaction: deleting a queue twice, or
/// when the join then rolls back, only costs unread first messages.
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
}
