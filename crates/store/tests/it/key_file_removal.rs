// SPDX-License-Identifier: AGPL-3.0-only
//! The T1 item goes with the profile (card PS-963, holder SL-HOLD-PS963-r2 notes
//! 2/7 to 5/7 and 8/7; ADR 0008 section 2.3 rule 7 (d) and section 2.10): the
//! removal of a profile lists the name of its locator of kind `0x10` once the key
//! file is gone and then removes the item through the clean-up of the list; the
//! clearing of an incomplete creation lists the name the same way and asks the
//! store nothing. Cases R1 to R18 and CL1 to CL10 of holder note 5/7, on real
//! files under a real profile lock.
//!
//! The source is a scripted `os-keychain` double: it stands in for the
//! credential store, not for cryptography, answers a scripted availability and
//! scripted removals, and writes every call into the one log the file-system
//! double writes too, so a test reads the order of files and store calls. The
//! wraps of the key files are structurally valid and never opened, as in
//! `tests/it/key_file_attempts.rs`; no Argon2id runs here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod clearing;
mod removal_failures;
mod removal_order;
pub(crate) mod support;
