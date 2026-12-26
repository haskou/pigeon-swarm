// SPDX-License-Identifier: AGPL-3.0-only
//! The profile of an identity, for the tests of a front end that may not open a profile itself. The
//! module exists only under `cfg(test)` or the `test-support` feature, which a product build never
//! enables.

use super::DeviceIdentity;
use crate::profile::Profile;

impl DeviceIdentity {
    /// The profile that this identity holds, still open: a test revokes a device with it right
    /// after the identity was published. The product opens the profile again with the password.
    #[must_use]
    pub fn into_profile_for_test(self) -> Profile {
        self.profile
    }
}
