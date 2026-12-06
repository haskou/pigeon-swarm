// SPDX-License-Identifier: AGPL-3.0-only
//! Every key of a [`DeviceSet`] with its status, for a front end that lists the
//! devices of an account (spec section 3.2, "Revoking a device").

use super::{DeviceSet, DeviceStatus};
use crate::device_auth::DeviceAuthPublicKey;

impl DeviceSet {
    /// Every key the set lists, with its status, in ascending key order: the
    /// pairs of [`DeviceSet::status`], standby and revoked keys included. Public
    /// data.
    #[must_use]
    pub fn statuses(&self) -> Vec<(DeviceAuthPublicKey, DeviceStatus)> {
        self.entries
            .values()
            .filter_map(|entry| Some((entry.key, self.status(&entry.key)?)))
            .collect()
    }
}
