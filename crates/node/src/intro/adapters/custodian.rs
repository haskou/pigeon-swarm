// SPDX-License-Identifier: AGPL-3.0-only
//! [`IntroDevices`] over the directory records.

use std::sync::Arc;

use pigeon_crypto::{device::DeviceId, device_auth::DeviceAuthPublicKey};
use pigeon_proto::mailbox_v1::limits::ACCOUNT_ID_BYTES;

use crate::{
    intro::ports::{IntroDevices, IntroPortError},
    records::bundle::SqliteBundleStore,
};

/// The custodian lookup of ADR 0021 section 2.7, "Where": the device's active
/// key, when this node holds the prekey pool that key published. The answer
/// comes from [`SqliteBundleStore::custodian_key`], which reads through the
/// record database's read connections and never its writer, so a lookup made
/// inside the intro lock cannot wait for a `DeviceList` join that is committing.
pub struct StoredIntroDevices {
    bundles: Arc<SqliteBundleStore>,
}

impl StoredIntroDevices {
    /// A lookup over the bundle and prekey store of this node.
    #[must_use]
    pub const fn new(bundles: Arc<SqliteBundleStore>) -> Self {
        Self { bundles }
    }
}

impl IntroDevices for StoredIntroDevices {
    fn custodian_key(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
    ) -> Result<Option<DeviceAuthPublicKey>, IntroPortError> {
        // A device id outside 1 to 127 has no device: the same answer as an
        // unknown one.
        let Ok(device_id) = DeviceId::new(device_id) else {
            return Ok(None);
        };
        self.bundles
            .custodian_key(account_id, device_id)
            .map_err(|error| {
                tracing::error!(%error, "the intro custodian lookup failed");
                IntroPortError
            })
    }
}
