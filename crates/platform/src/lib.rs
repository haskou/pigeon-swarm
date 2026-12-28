// SPDX-License-Identifier: AGPL-3.0-only
//! Per-platform adapters (keychain, disk, transport); the only place with
//! platform `cfg`. What each module serves, its anchors, and the
//! test-support helpers: ADR 0004 decision 1.
//!
//! Start-up hardens the process ([`harden_process`], ADR 0001 section 2.7.2
//! item 4), checks the random generator, refuses `SSLKEYLOGFILE`
//! ([`refuse_key_log_env`]) and runs the cryptographic self-test it is given,
//! in this order, through [`secure_process`].
//!
//! Every native target but Linux and macOS is refused before any profile file
//! is created or read ([`target_gate`]).
//!
//! Fixed-length secret buffers live in locked memory, out of core dumps on
//! Linux, through [`locked_memory`] (ADR 0001 section 2.7.1 rule 11).

pub mod capability;
#[cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(test, feature = "pasteboard")
))]
pub mod clipboard;
pub mod clock;
pub mod data_dir;
pub mod default_dir;
pub mod error_chain;
mod hardening;
pub mod key_files;
mod key_log;
pub mod keystore;
pub mod locked_memory;
pub mod log_caps;
pub mod maybe_send;
pub mod memory;
pub mod monotonic;
mod owner_only;
#[cfg(any(test, feature = "pasteboard"))]
pub mod pasted_secret;
#[cfg(unix)]
mod place_check;
pub mod profile_lock;
mod startup;
pub mod target_gate;
pub mod terminal;
pub mod timer;
pub mod ui_language;
pub mod utc_offset;

#[cfg(any(test, feature = "test-support"))]
pub use hardening::denying;
pub use hardening::{HardenError, Hardening, harden_process};
pub use key_log::{KEY_LOG_ENV, KeyLogEnvSet, refuse_key_log_env};
pub use owner_only::AclRefusal;
pub use startup::{SelfTestFailed, StartupError, secure_process};
