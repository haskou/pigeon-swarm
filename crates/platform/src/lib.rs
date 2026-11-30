// SPDX-License-Identifier: AGPL-3.0-only
//! Per-platform adapters (keychain, disk, transport); the only place with
//! platform `cfg`. What each module serves, its anchors, and the
//! test-support helpers: ADR 0004 decision 1.
//!
//! - [`harden_process`] (spec section 3.4.4) and the start-up refusal of
//!   `SSLKEYLOGFILE` ([`refuse_key_log_env`]);
//! - the clocks ([`clock`], [`monotonic`]), the timer port ([`timer`]) and the
//!   [`maybe_send`] bound, the memory probe of the password KDF ([`memory`])
//!   and the key-protection capabilities ([`capability`]);
//! - the key files ([`key_files`]), the profile lock ([`profile_lock`]), the
//!   keystore factor port ([`keystore`]), secret terminal input ([`terminal`])
//!   and the data directory of the node ([`data_dir`]);
//! - [`error_chain`], the one printer of an error chain for the binaries.
//!
//! Every native target but Linux is refused before any profile file is
//! created or read ([`target_gate`]).

pub mod capability;
pub mod clock;
pub mod data_dir;
pub mod error_chain;
mod hardening;
pub mod key_files;
mod key_log;
pub mod keystore;
pub mod maybe_send;
pub mod memory;
pub mod monotonic;
pub mod profile_lock;
pub mod target_gate;
pub mod terminal;
#[cfg(test)]
mod test_files;
pub mod timer;

#[cfg(any(test, feature = "test-support"))]
pub use hardening::denying;
pub use hardening::{HardenError, Hardening, harden_process};
pub use key_log::{KEY_LOG_ENV, KeyLogEnvSet, refuse_key_log_env};
