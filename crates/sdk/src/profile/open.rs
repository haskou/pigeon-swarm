// SPDX-License-Identifier: AGPL-3.0-only
//! The life of a [`Profile`](super::Profile) at its path: every entry that
//! opens, creates or checks a profile is in this folder, and nowhere else (the
//! open chain is ADR 0028 section 2.5.8).
//!
//! - `entries`: [`Profile::open_or_create`](super::Profile::open_or_create),
//!   its `_in` form, the entry for an identity's parsed seed and the two seams
//!   under every entry that takes a caller's seed (`open_in`, `open_in_as`);
//! - `device`: the entries of a device that is not the first of its account,
//!   of a recovery and of the resume of a recovery;
//! - `stored`: the entry that opens with the password alone, and the one the
//!   activation of a new device calls with the lock it holds;
//! - `check_new`: the check that runs before a client shows a new seed;
//! - `from`: the one function under every entry that reads or writes the key
//!   files, split in the unlock or creation and the rest of the open;
//! - `staging`: the records of a new profile in its staging database.
//!
//! Kept apart from `profile.rs` to keep that file under the size limit.

mod check_new;
mod device;
mod entries;
mod from;
pub(super) mod staging;
mod stored;
