// SPDX-License-Identifier: AGPL-3.0-only
//! The profile chain with real keys: Argon2id at its production cost,
//! AES-256-GCM wraps and a real `SQLCipher` file in a temporary directory. The
//! keys and the database are always real; only the file system is doubled, and
//! only in the tests that need one operation to fail.

use crate::test_file_system::{FileOverrides, Forwarding};
use crate::test_files;
use pigeon_test_support::files;
use std::{
    fmt::Debug,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use pigeon_crypto::log_forms::Watched;
use pigeon_crypto::{
    error::{LocalProtectionError, PasswordError},
    prekeys::MAX_PREKEY_ID,
};
use pigeon_platform::{
    key_files::{
        KeyFileTarget, SiblingFile, StagingPromotion, TargetRole, permission_bits,
        widen_permission_bits,
    },
    memory::{MemInfo, MemoryProbe},
    monotonic::ManualMonotonicClock,
    profile_lock::ProfileLock,
};

mod authorization;
mod binding_order;
mod canonical_names;
mod change_password;
mod creation_kill;
mod device_id;
mod exists;
mod helpers;
mod incomplete_creation;
mod key_file_lock;
mod key_file_mode;
mod key_protection;
pub(crate) mod log_capture;
mod open_and_refusals;
mod prekey_claims;
mod raise;
mod removal;
mod root_key_hedge;
mod single_open;
mod stored_seed;
mod test_cost;

use log_capture::Capture;

use super::test_environment::UnknownMemory;
use super::*;
use helpers::*;
use pigeon_store::error::PrekeyError;

/// An environment with unknown memory and a fast clock. It stays in this module,
/// not in `helpers`: the pinned digest of the suppression site of
/// `key_file_lock::token_of_a_real_unlock` covers the definition path of the call.
fn quiet_environment() -> Environment {
    Environment::with_ports(Box::new(UnknownMemory), Box::new(fast_clock()))
}
