// SPDX-License-Identifier: AGPL-3.0-only
//! Per-platform adapters (keychain, disk, transport); the only place with platform `cfg`.
//!
//! Today: process hardening ([`harden_process`], spec §3.4.4), the start-up
//! refusal of `SSLKEYLOGFILE` ([`refuse_key_log_env`], PS-097) and the wall
//! clock ([`clock`], ADR 0004 section 4). Real logic for the other adapters
//! lands in later cards.

pub mod clock;
mod hardening;
mod key_log;

pub use hardening::{HardenError, Hardening, harden_process};
pub use key_log::{KEY_LOG_ENV, KeyLogEnvSet, refuse_key_log_env};
