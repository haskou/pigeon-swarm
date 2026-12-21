// SPDX-License-Identifier: AGPL-3.0-only
//! The one open of this crate at the production cost (ADR 0002 section 2.3): the
//! product reader `KeyFiles::new` and the product derivation, end to end. Every
//! other test of the crate runs at the test cost (amendment 2026-11-10), outside
//! the `argon2-heavy` nextest group; this module is the crate's entry in the
//! `argon2-production` filter of `.config/nextest.toml`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::kdf::cost::KdfCost;
use pigeon_crypto::local_protection::database_key::open_database_key;
use pigeon_crypto::local_protection::unlock_password_only_for_tests;
use pigeon_crypto::password::Password;
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_store::key_files::{KeyFiles, PlatformFiles};

use crate::key_files::{PASSWORD_OF_THE_REAL_CHAIN, create, real_key_file_at};
use crate::shared::with_environment_at;
use pigeon_key_protection_charter::KeyProtectionCharter;

/// The one open of this crate at the production cost: a key file wrapped at the
/// product tuple is written, read by `KeyFiles::new` and unlocked, so the product
/// reader and the product derivation are exercised end to end.
#[test]
fn a_production_key_file_is_read_back_and_unlocked_at_the_production_cost() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("profile.db");
    let (_root_key, written) = real_key_file_at(KdfCost::PRODUCTION);
    create(&database, &written, None).unwrap();

    let (read, locator) = KeyFiles::new(&database, &PlatformFiles)
        .unwrap()
        .read_for_unlock()
        .unwrap();
    let unlocked = with_environment_at(
        &ManualMonotonicClock::stepping(Duration::from_millis(1)),
        KdfCost::PRODUCTION,
        |environment| {
            unlock_password_only_for_tests(
                &read.root_key,
                &Password::for_unlock(PASSWORD_OF_THE_REAL_CHAIN).unwrap(),
                RamPolicy::Checked,
                environment,
            )
            .unwrap()
        },
    );

    assert_eq!(locator, None);
    let (root_key, _raised) = unlocked.into_parts(&KeyProtectionCharter::mint());
    assert!(open_database_key(&root_key, &read.database_key).is_ok());
}
