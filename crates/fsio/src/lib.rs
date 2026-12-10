// SPDX-License-Identifier: AGPL-3.0-only
//! The raw file and clock calls of `pigeon-platform`, behind functions whose
//! argument types carry the policy (spec section 3.15.7, ADR 0008 section 2.10,
//! ADR 0004 section 3):
//!
//! - an exclusive create is owner-only and mints the token a commit spends;
//! - every commit of the durability barrier is a fixed order of steps, and no
//!   single step is public;
//! - one opened lock sidecar locks at most once;
//! - the mode of a data directory changes only on the one this call created.
//!
//! No public item takes a raw flag or mode. Only `pigeon-platform` depends on
//! this crate and it re-exports none of its items. Off unix every file function
//! answers `io::ErrorKind::Unsupported` before any file-system call.

pub mod barrier;
pub mod clock;
#[cfg(target_os = "linux")]
pub mod data_dir;
pub mod lock;
#[cfg(any(test, not(unix)))]
mod off_unix;
pub mod owner_only;

#[cfg(test)]
mod file_call_tests;
