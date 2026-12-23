// SPDX-License-Identifier: AGPL-3.0-only
//! The clearing of an incomplete creation at a creation (spec section 3.15.7).

use super::*;
use crate::error::StoreCause;

/// Leaves at `path` a creation under `store` that stopped before its rename: the
/// profile is made and closed, and its database moved back to the staging name
/// `<db>.creating`, beside its key file. Returns the bytes of that key file.
fn plant_a_creation_stopped_before_its_rename(store: &CountingKeyStore, path: &Path) -> Vec<u8> {
    drop(create_on(store, path).unwrap());
    files::rename(path, sibling(path, ".creating")).unwrap();
    std::fs::read(sibling(path, KEY_FILE)).unwrap()
}

/// A creation at a path where an earlier creation stopped after its key file
/// clears that key file with its staging database and creates, on both tiers
/// and in both modes (`OpenOrCreate`, `CreateNew`): the new key file is another
/// one, the staging database is gone, the profile opens again, and on T1 the
/// old item is retired by the clean-up after the clearing.
#[test]
fn a_creation_clears_an_incomplete_creation_and_creates() {
    let tiers = [
        ("T1", Script::present()),
        ("T2", Script::answering(Availability::Absent)),
    ];
    for (tier, script) in tiers {
        for recovery in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let path = database_path(&directory);
            let store = CountingKeyStore::new(script.clone());
            let old_key_file = plant_a_creation_stopped_before_its_rename(&store, &path);
            let old_items = store.item_names();
            let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();

            let created = with_key_store(&store, || {
                if recovery {
                    Profile::create_with_seed_as_device(
                        &path,
                        PASSWORD.as_bytes(),
                        &seed,
                        DeviceId::new(2).unwrap(),
                        &crate::profile::environment::ProfileEnvironment::for_open(),
                    )
                } else {
                    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED)
                }
            });

            let case = format!("{tier}, recovery {recovery}");
            assert!(created.is_ok(), "{case}: {:?}", created.err());
            drop(created);
            assert_ne!(
                std::fs::read(sibling(&path, KEY_FILE)).unwrap(),
                old_key_file,
                "{case}"
            );
            assert!(!sibling(&path, ".creating").exists(), "{case}");
            for old in &old_items {
                assert!(
                    !store.item_names().contains(old),
                    "{case}: the old item is retired"
                );
            }
            // A recovery's profile that kept no list opens for the recovery only.
            let reopened = if recovery {
                with_key_store(&store, || {
                    Profile::open_unconfirmed_with_seed(
                        &path,
                        PASSWORD.as_bytes(),
                        &seed,
                        &crate::profile::environment::ProfileEnvironment::for_open(),
                    )
                })
            } else {
                open_on(&store, &path)
            };
            assert!(reopened.is_ok(), "{case}: {:?}", reopened.err());
        }
    }
}

/// A creation while another handle holds the profile lock (a creation in flight,
/// or an open profile) stops before any clearing: every file of the incomplete
/// creation at the path stays byte for byte.
#[test]
fn a_creation_while_another_handle_holds_the_lock_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));
    plant_a_creation_stopped_before_its_rename(&store, &path);
    let before = files_of(directory.path());
    let held = ProfileLock::acquire(&path).unwrap();

    let refused = create_on(&store, &path);

    assert!(
        matches!(refused, Err(ProfileError::AlreadyOpen)),
        "{:?}",
        refused.err()
    );
    assert_eq!(files_of(directory.path()), before);
    drop(held);
}

/// A clearing refused before any removal (a key file whose database moved away)
/// runs no clean-up: an entry the store would be asked about stays unasked, and
/// every file stays byte for byte.
#[test]
fn a_clearing_refused_before_any_removal_runs_no_clean_up() {
    let (directory, elsewhere) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let path = database_path(&directory);
    let pending = leave_pending_entries(&path, 1);
    drop(t2_profile(&path));
    files::rename(&path, elsewhere.path().join("profile.db")).unwrap();
    let (before, asked) = (files_of(directory.path()), pending.count(is_remove));

    let refused = create_on(&pending, &path);

    assert!(
        matches!(
            refused,
            Err(ProfileError::Store(StoreCause(
                StoreError::StorageMissingOrPresent
            )))
        ),
        "{:?}",
        refused.err()
    );
    assert_eq!(pending.count(is_remove), asked, "no clean-up ran");
    assert_eq!(files_of(directory.path()), before);
}

/// The clean-up runs once after the clearing of a creation, also after a
/// clearing that failed once its key file went: the one pending entry is asked
/// exactly once either way. The failed clearing refuses the creation and keeps
/// the staging database.
#[test]
fn a_creation_runs_the_clean_up_once_after_its_clearing_also_a_failed_one() {
    for failing in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = database_path(&directory);
        let pending = leave_pending_entries(&path, 1);
        let mut kept = Script::answering(Availability::Absent);
        kept.removals = vec![Ok(Removal::AbsentPending); 64];
        pending.set_script(kept);
        plant_a_creation_stopped_before_its_rename(&pending, &path);
        assert_eq!(listed(&path).map(|names| names.len()), Some(1));
        let asked = pending.count(is_remove);
        let staging_fails = Forwarding(OneWriteFails::new(Failure::StagingRemoval));
        let files: &dyn FileSystem = if failing {
            &staging_fails
        } else {
            &PlatformFiles
        };

        let created = create_over(&pending, &path, files);

        assert_eq!(pending.count(is_remove) - asked, 1, "failing {failing}");
        if failing {
            assert!(
                matches!(
                    created,
                    Err(ProfileError::Store(StoreCause(StoreError::Io(_))))
                ),
                "{:?}",
                created.err()
            );
            assert!(
                !sibling(&path, KEY_FILE).exists(),
                "the key file went first"
            );
            assert!(
                sibling(&path, ".creating").exists(),
                "the staging database is kept"
            );
        } else {
            assert!(created.is_ok(), "{:?}", created.err());
        }
    }
}
