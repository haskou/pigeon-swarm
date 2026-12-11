// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection of a profile, end to end through the product entries.
//!
//! Real files under a real profile lock, the real Argon2id and HKDF; the T1
//! store is the counting store of `test_environment`, installed on the thread
//! of the test, so the environments the product code makes itself see it. A
//! file-system double is used only to fail one write.

use crate::profile::environment::kdf_cost_of_this_build;
use std::{
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use pigeon_platform::{
    key_files::{
        AttemptList, KeyFileTarget, ReadError, RecordAttemptError, RecordedAttempt, SiblingFile,
        TargetRole,
    },
    keystore::{
        Availability, FactorSourceError, KeyLocator, KeyLossReason, PreparedLocator, Removal,
        TemporaryReason,
    },
};

use crate::error::ProtectionCause;

use super::super::{
    key_protection::{KeyStoreClass, ProtectionLevel, SetUpRefusal, clean_up_under_lock},
    test_environment::{
        CountingKeyStore, Crash, NAME_LEN, NAME_PREFIX, Script, StoreCall, with_key_store,
    },
};
use super::*;

mod clean_up;
mod first_run_tier;
mod helpers;
mod incomplete_creation;
mod protection;
mod protection_offer;
mod raise;
mod set_up_order;
mod staged_creation;
mod unlock_dispatch;

use helpers::*;

// This test stays in the root file: its `#[expect]` is a reviewed site of
// `tools/guards/keylint/suppression-sites.txt`, keyed by this file and module path.
/// K27: a key file of a hardware kind is never read through the T1 store: this
/// build has no T0 adapter, so the unlock is `Temporary(WrongAdapter)` and the
/// store is asked nothing.
#[test]
fn a_hardware_wrap_is_wrong_adapter_and_never_read_through_the_t1_store() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    drop(t2_profile(&path));
    let store = CountingKeyStore::new(Script::present());
    let (wrap, locator) = super::key_file_lock::hardware_wrap_and_locator();
    {
        let key_files =
            KeyFiles::with_kdf_cost(&path, &PlatformFiles, kdf_cost_of_this_build()).unwrap();
        let mut lock = ProfileLock::acquire(&path).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "plants a key file of a hardware kind, a store call with no product site in the sdk"
        )]
        let changed = key_files.change_kind(&mut lock, &wrap, Some(&locator), &store);
        assert_eq!(
            changed.unwrap(),
            pigeon_store::key_files::KindChanged::Complete
        );
    }

    let refused = open_on(&store, &path).err().unwrap();

    assert!(matches!(
        refused,
        ProfileError::Protection(ProtectionCause(LocalProtectionError::Factor(
            pigeon_crypto::factor::FactorError::Temporary(TemporaryReason::WrongAdapter)
        )))
    ));
    assert_eq!(store.calls(), Vec::<StoreCall>::new());
}
