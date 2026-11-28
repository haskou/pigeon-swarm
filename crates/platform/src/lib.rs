// SPDX-License-Identifier: AGPL-3.0-only
//! Per-platform adapters (keychain, disk, transport); the only place with platform `cfg`.
//!
//! - [`harden_process`] (spec section 3.4.4) and the start-up refusal of `SSLKEYLOGFILE`
//!   ([`refuse_key_log_env`]);
//! - the wall clock ([`clock`], ADR 0004 section 4) and the suspend-counting monotonic clock
//!   of deadlines ([`monotonic`]);
//! - the memory probe of the password KDF ([`memory`], ADR 0002 sections 2.4 and 2.5) and the
//!   platform capabilities of the key protection ([`capability`], ADR 0008 section 2.9 rule 1);
//! - the owner-only, atomic key files next to the database ([`key_files`], ADR 0008 section
//!   2.10) and the single-open lock of a profile file ([`profile_lock`]);
//! - the keystore factor port ([`keystore`], ADR 0008 section 2.7) with its Linux Secret
//!   Service adapter;
//! - the unbuffered, optionally echo-free reading of secret lines ([`terminal`]) and the
//!   owner-only data directory of the node, created `0700` and refused when another local
//!   user could reach it ([`data_dir`], spec section 4.1);
//! - the one text of an error and its causes, for the binaries that print a failure
//!   ([`error_chain`]).
//!
//! Every native target but Linux is refused before any profile file is created
//! or read ([`target_gate`]): [`harden_process`] and
//! [`ProfileLock::acquire`](profile_lock::ProfileLock::acquire) ask for its
//! clearance first.

pub mod capability;
pub mod clock;
pub mod data_dir;
pub mod error_chain;
mod hardening;
pub mod key_files;
mod key_log;
pub mod keystore;
pub mod memory;
pub mod monotonic;
pub mod profile_lock;
pub mod target_gate;
pub mod terminal;
#[cfg(test)]
mod test_files;

#[cfg(any(test, feature = "test-support"))]
pub use hardening::denying;
pub use hardening::{HardenError, Hardening, harden_process};
pub use key_log::{KEY_LOG_ENV, KeyLogEnvSet, refuse_key_log_env};
