// SPDX-License-Identifier: AGPL-3.0-only
//! How the deletion of a removed device's profile ends: under the lock of its own open, with each
//! outcome of the one removal body returned as it is. The key store is the scripted one in memory.

use std::{cell::RefCell, io};

use pigeon_platform::{
    key_files::{KeyFileTarget, ReadError, SiblingFile, TargetRole},
    keystore::{FactorSourceError, TemporaryReason},
    profile_lock::{LockError, ProfileLock},
};
use pigeon_store::key_files::{FileSystem, PlatformFiles};

use super::*;
use crate::{
    error::StoreCause,
    profile::test_environment::{CountingKeyStore, Script, with_key_store},
    test_file_system::{FileOverrides, Forwarding},
};

/// The real file system, which fails the removal of the file of one role and hands out other bytes
/// for the locator of the key store item.
#[derive(Default)]
struct Faults {
    kept: Option<TargetRole>,
    unusable_locator: bool,
}

impl FileOverrides for Faults {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        if self.unusable_locator && path.to_string_lossy().ends_with(".locator-10") {
            return Ok(b"names no item".to_vec());
        }
        PlatformFiles.read_bounded(path, max_len)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        if self.kept == Some(target.role()) {
            return Err(io::Error::other("refused by the test"));
        }
        PlatformFiles.remove(target)
    }
}

/// The real file system, which tries to take the lock of the profile at each removal, as another
/// process does, and records whether that was refused.
struct SecondOpener {
    database: PathBuf,
    refused: RefCell<Vec<bool>>,
}

impl FileOverrides for SecondOpener {
    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        let second = ProfileLock::acquire(&self.database);
        self.refused
            .borrow_mut()
            .push(matches!(second, Err(LockError::AlreadyHeld)));
        drop(second);
        PlatformFiles.remove(target)
    }
}

/// Runs `test` with a profile whose device key is an item of `store`.
fn with_an_item<T>(store: &CountingKeyStore, test: impl AsyncFnOnce(Stopped) -> T) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    with_key_store(store, || {
        runtime.block_on(async {
            let stopped = Stopped::confirmed().await;
            assert_eq!(store.item_names().len(), 1, "the profile has its item");
            test(stopped).await
        })
    })
}

/// Deletes the profile of `stopped` through `files`, with the proof and a preview of now.
async fn delete_through(
    stopped: &Stopped,
    files: &dyn FileSystem,
) -> Result<ProfileRemoved, RecoveryError> {
    let served = stopped.revoking(KEPT + 1);
    let preview = stopped.preview_at(&served).await?;
    stopped
        .candidate(&served)
        .await
        .delete_removed_device_profile_through(
            &stopped.path,
            PASSWORD,
            GateResult::PasswordVerified,
            &preview,
            files,
        )
}

#[test]
fn a_second_opener_is_refused_until_the_last_file_went() {
    let store = CountingKeyStore::new(Script::present());

    with_an_item(&store, async |stopped| {
        let opener = Forwarding(SecondOpener {
            database: stopped.path.clone(),
            refused: RefCell::new(Vec::new()),
        });

        let removed = delete_through(&stopped, &opener).await.unwrap();

        assert_eq!(removed, ProfileRemoved::Complete);
        let attempts = opener.0.refused.into_inner();
        assert_ne!(attempts.len(), 0);
        assert!(attempts.iter().all(|refused| *refused), "{attempts:?}");
        drop(ProfileLock::acquire(&stopped.path).unwrap());
        assert_only_the_lock_file_stays(stopped.directory.path());
    });
    assert!(store.item_names().is_empty(), "the item went too");
}

#[test]
fn what_a_deletion_kept_is_returned_and_never_reported_as_complete() {
    let item_stays = Script {
        removals: vec![Err(FactorSourceError::Temporary(
            TemporaryReason::StoreLocked,
        ))],
        ..Script::present()
    };
    let rows = [
        (item_stays, Faults::default(), ProfileRemoved::T1ItemKept),
        (
            Script::present(),
            Faults {
                unusable_locator: true,
                ..Faults::default()
            },
            ProfileRemoved::UnusableT1LocatorKept,
        ),
        (
            Script::present(),
            Faults {
                kept: Some(TargetRole::Sibling(SiblingFile::Locator(0x10))),
                ..Faults::default()
            },
            ProfileRemoved::LocatorKept,
        ),
    ];
    for (script, faults, expected) in rows {
        let store = CountingKeyStore::new(Script::present());
        with_an_item(&store, async |stopped| {
            store.set_script(script);

            let removed = delete_through(&stopped, &Forwarding(faults)).await.unwrap();

            assert_eq!(removed, expected);
            assert!(!stopped.path.exists(), "{expected:?}");
            let finished =
                Profile::remove_in(&stopped.path, &ProfileEnvironment::for_open()).unwrap();
            assert_eq!(finished, ProfileRemoved::Complete, "after {expected:?}");
            assert_only_the_lock_file_stays(stopped.directory.path());
        });
    }
}

#[test]
fn a_file_that_cannot_go_is_an_error_and_the_next_call_ends_the_deletion() {
    let store = CountingKeyStore::new(Script::present());

    with_an_item(&store, async |stopped| {
        let faults = Faults {
            kept: Some(TargetRole::Database),
            ..Faults::default()
        };

        let failed = delete_through(&stopped, &Forwarding(faults)).await;

        assert_is_an_io_error(&failed);
        assert!(stopped.path.exists(), "the profile still opens");
        let removed = delete_through(&stopped, &PlatformFiles).await.unwrap();
        assert_eq!(removed, ProfileRemoved::Complete);
        assert_only_the_lock_file_stays(stopped.directory.path());
    });
}

#[test]
fn a_deletion_that_stopped_after_the_database_went_is_ended_by_remove_in() {
    let store = CountingKeyStore::new(Script::present());

    with_an_item(&store, async |stopped| {
        let faults = Faults {
            kept: Some(TargetRole::Sibling(SiblingFile::KeyFile)),
            ..Faults::default()
        };

        let failed = delete_through(&stopped, &Forwarding(faults)).await;

        assert_is_an_io_error(&failed);
        assert!(!stopped.path.exists(), "the database is gone");
        let removed = Profile::remove_in(&stopped.path, &ProfileEnvironment::for_open()).unwrap();
        assert_eq!(removed, ProfileRemoved::Complete);
        assert_only_the_lock_file_stays(stopped.directory.path());
    });
}

fn assert_is_an_io_error(result: &Result<ProfileRemoved, RecoveryError>) {
    assert!(
        matches!(
            result,
            Err(RecoveryError::Profile(ProfileError::Store(StoreCause(
                StoreError::Io(io::ErrorKind::Other)
            ))))
        ),
        "{result:?}"
    );
}
