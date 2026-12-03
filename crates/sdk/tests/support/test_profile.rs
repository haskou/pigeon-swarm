// SPDX-License-Identifier: AGPL-3.0-only
//! Real device state for the integration tests of `pigeon-sdk` and of `pigeon-libp2p-client`, which
//! includes this file by path: a real profile per device, made by the product entry at the test
//! cost of ADR 0002 section 2.3 (amendment 2026-11-10), on a file of its own. No doubles.

use std::ops::Deref;

use pigeon_sdk::{Profile, UserAuthorization, new_device_draft::ProfileEnvironment};

/// The environment of every profile, recovery and identity an integration test
/// opens when its subject is not the Argon2id cost: the default environment of
/// the product entries ([`ProfileEnvironment::for_open`]) with the test cost of
/// ADR 0002 section 2.3 (amendment 2026-11-10), which only the `test-support`
/// build of `pigeon-crypto` can name. Only the cost moves; the memory reading,
/// the clocks, the T1 store and the raise attempt stay the product's. A test
/// whose assertion depends on the product cost (rule R-REAL) opens through the
/// default entries instead.
pub fn test_cost_environment() -> ProfileEnvironment {
    ProfileEnvironment::for_open().with_kdf_cost(pigeon_crypto::kdf::cost::test_cost::policy())
}

/// The password of the profiles of [`confirmed_profile_for_seed`].
pub const CONFIRMATION_PASSWORD: &[u8] = b"sdk test confirmation password";

/// A real profile of the account of `seed_text` and its password
/// confirmation, made the way the product makes them: the password typed again
/// (`Profile::authorize`, Argon2id at the cost of the profile, here the test
/// cost of [`test_cost_environment`], twice). The account is the one
/// `Account::from_seed_bytes` gives, device id 1. Keep the folder for as long
/// as the profile is used.
pub fn confirmed_profile_for_seed(
    seed_text: &[u8],
) -> (tempfile::TempDir, Profile, UserAuthorization) {
    const PASSWORD: &[u8] = CONFIRMATION_PASSWORD;
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create_in(
        &directory.path().join("confirmation.db"),
        PASSWORD,
        seed_text,
        &test_cost_environment(),
    )
    .unwrap();
    let authorization = profile.authorize(PASSWORD).unwrap();
    (directory, profile, authorization)
}

/// The password of the profile of every [`TestProfile`].
const TEST_PROFILE_PASSWORD: &[u8] = b"sdk test device password";

/// A real profile of an account that no test is about, in a folder of its own.
pub struct TestProfile {
    profile: Profile,
    /// Holds the profile file for as long as the profile is used.
    _directory: tempfile::TempDir,
}

impl TestProfile {
    /// Creates a new profile at the test cost ([`test_cost_environment`]).
    pub fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::open_or_create_in(
            &directory.path().join("profile.db"),
            TEST_PROFILE_PASSWORD,
            pigeon_crypto::mothers::provisioning_b(),
            &test_cost_environment(),
        )
        .unwrap();
        Self {
            profile,
            _directory: directory,
        }
    }
}

impl Deref for TestProfile {
    type Target = Profile;

    fn deref(&self) -> &Profile {
        &self.profile
    }
}
