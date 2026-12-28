// SPDX-License-Identifier: AGPL-3.0-only
//! The raw file and clock calls of `pigeon-platform`, behind functions whose
//! argument types carry the policy (spec section 3.15.7, ADR 0008 section 2.10,
//! ADR 0004 section 3):
//!
//! - an exclusive create is owner-only and mints the token a commit spends;
//! - every commit of the durability barrier is a fixed order of steps, and no
//!   single step is public;
//! - one opened lock sidecar locks at most once;
//! - a key file of the node is opened for reading without following a link or
//!   blocking, and judged on its descriptor;
//! - the mode of a data directory changes only on the one this call created;
//! - the dump filter of the process can only be emptied (Linux and Android).
//!
//! No public item takes a raw flag or mode but `owner_only::set_mode_for_a_test`
//! and `test_files::rustix_open` (feature `test-support`); `barrier::move_onto`, `barrier::remove_durably`,
//! `barrier::name_folder` and `barrier::keep_folder` take raw paths, as the rules that
//! bind them to a lock or a data directory stay in `pigeon-platform`, the only dependent, which re-exports none of these items.
//! Off unix every file function answers `Unsupported` before any file call.

pub mod barrier;
pub mod clock;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod core_filter;
#[cfg(unix)]
pub mod data_dir;
pub mod key_file;
pub mod lock;
#[cfg(any(test, not(unix)))]
mod off_unix;
pub mod owner_only;
#[cfg(any(test, feature = "test-support"))]
pub mod test_files;

#[cfg(test)]
mod file_call_tests;
