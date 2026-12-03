// SPDX-License-Identifier: AGPL-3.0-only
//! A real profile of the own device for the unit tests of the adapters, at the test cost of ADR 0002
//! section 2.3.

use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthPublicKey, mothers,
};
use pigeon_sdk::{Profile, new_device_draft::ProfileEnvironment, port::OwnIntroQueue};

/// The seed of the account of every scene.
pub(super) const SEED: &[u8; 64] = mothers::provisioning_a();
const PASSWORD: &[u8] = b"libp2p adapter test password";

/// A profile in a folder of its own.
pub(super) struct Scene {
    pub(super) profile: Profile,
    _directory: tempfile::TempDir,
}

impl Scene {
    pub(super) fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let environment = ProfileEnvironment::for_open()
            .with_kdf_cost(pigeon_crypto::kdf::cost::test_cost::policy());
        let profile = Profile::open_or_create_in(
            &directory.path().join("profile.db"),
            PASSWORD,
            SEED,
            &environment,
        )
        .unwrap();
        Self {
            profile,
            _directory: directory,
        }
    }

    pub(super) fn account_id(&self) -> AccountId {
        *OwnIntroQueue::of(&self.profile).account_id()
    }

    pub(super) fn own_id(&self) -> DeviceId {
        OwnIntroQueue::of(&self.profile).device_id()
    }

    pub(super) fn own_key(&self) -> DeviceAuthPublicKey {
        self.profile.device_key_for_test().public_key().unwrap()
    }
}
