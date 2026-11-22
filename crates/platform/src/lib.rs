// SPDX-License-Identifier: AGPL-3.0-only
//! Per-platform adapters (keychain, disk, transport); the only place with platform `cfg`.
//!
//! Today: process hardening ([`harden_process`], spec §3.4.4), the start-up
//! refusal of `SSLKEYLOGFILE` ([`refuse_key_log_env`], PS-097) and the wall
//! clock ([`clock`], ADR 0004 section 4) and the memory probe of the password
//! KDF ([`memory`], ADR 0002 sections 2.4 and 2.5) and the owner-only, atomic
//! key files next to the database ([`key_files`], ADR 0008 section 2.10) and the
//! platform capabilities of the key protection ([`capability`], ADR 0008
//! section 2.9 rule 1) and the unbuffered, optionally echo-free reading of
//! secret lines from standard input ([`terminal`], PS-408) and the
//! suspend-counting monotonic clock of deadlines ([`monotonic`], PS-233) and the
//! single-open lock of a profile file ([`profile_lock`], PS-730) and the keystore
//! factor port ([`keystore`], ADR 0008 section 2.7, PS-210) with its Linux Secret Service adapter (PS-839) and the owner-only data directory of the node, created `0700` and
//! refused when another local user could reach it ([`data_dir`], spec section 4.1). Real logic for the other adapters
//! lands in later cards.
//!
//! Every native target but Linux is refused before any profile file is created
//! or read ([`target_gate`]): [`harden_process`] and
//! [`ProfileLock::acquire`](profile_lock::ProfileLock::acquire) ask for its
//! clearance first.

pub mod capability;
pub mod clock;
pub mod data_dir;
mod hardening;
pub mod key_files;
mod key_log;
pub mod keystore;
pub mod memory;
pub mod monotonic;
pub mod profile_lock;
pub mod target_gate;
pub mod terminal;

pub use hardening::{HardenError, Hardening, harden_process};
pub use key_log::{KEY_LOG_ENV, KeyLogEnvSet, refuse_key_log_env};
