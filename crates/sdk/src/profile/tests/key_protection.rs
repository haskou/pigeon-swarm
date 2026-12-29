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

use pigeon_key_protection::clean_up::clean_up_under_lock;

use super::super::{
    key_protection::{KeyStoreClass, ProtectionLevel, SetUpRefusal},
    test_environment::{
        CountingKeyStore, Crash, NAME_LEN, NAME_PREFIX, Script, StoreCall, with_key_store,
    },
};
use super::*;

mod clean_up;
mod first_run_tier;
mod hardware;
mod helpers;
mod incomplete_creation;
mod protection;
mod protection_offer;
mod raise;
mod set_up_order;
mod staged_creation;
mod unlock_dispatch;

use helpers::*;
