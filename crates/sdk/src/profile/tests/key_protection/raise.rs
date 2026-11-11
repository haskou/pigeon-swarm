// SPDX-License-Identifier: AGPL-3.0-only
//! The raise of a T1 wrap (ADR 0002 section 2.5, ADR 0008 section 2.8): a profile
//! of the OS credential store tier written at the production cost and opened in
//! an environment that raises. The test cost never raises (ADR 0002 section 2.3,
//! amendment 2026-11-10), so this test runs at the production cost, in the
//! `argon2-production` filter of `.config/nextest.toml`.

use super::super::raise::raising_environment;
use super::*;

/// As [`create_on`], at the production cost: a raise (ADR 0002 section 2.5)
/// exists only there, and the production reader refuses a wrap written at the
/// test cost.
fn create_on_at_production(store: &CountingKeyStore, path: &Path) -> Result<Profile, ProfileError> {
    let seed = pigeon_crypto::seed::Seed::from_provisioning(SEED).unwrap();
    with_key_store(store, || {
        Profile::open_in(
            path,
            PASSWORD.as_bytes(),
            &seed,
            &PlatformFiles,
            &Environment::for_open().with_production_cost(),
        )
    })
}

#[test]
fn a_raised_t1_wrap_stays_t1_and_reopens() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::present());
    drop(create_on_at_production(&store, &path).unwrap());
    let name = t1_name_on_disk(&path);
    let wrap_before = std::fs::read(sibling(&path, KEY_FILE)).unwrap();
    let seed = pigeon_crypto::seed::Seed::from_provisioning(SEED).unwrap();

    let raised = with_key_store(&store, || {
        Profile::open_in(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            &PlatformFiles,
            &raising_environment(),
        )
    });
    drop(raised.unwrap());
    let wrap_after = std::fs::read(sibling(&path, KEY_FILE)).unwrap();
    let reopened = open_on(&store, &path).unwrap();

    assert_ne!(wrap_after, wrap_before, "the open stored a raised wrap");
    assert_eq!(kind_on_disk(&path), T1_KIND);

    assert_eq!(
        reopened.key_protection().unwrap(),
        KeyProtection::OsKeychain
    );
    assert_eq!(t1_name_on_disk(&path), name, "the locator stays");
    assert_eq!(store.count(is_remove), 0);
}
