// SPDX-License-Identifier: AGPL-3.0-only
//! The set of seen message ids through the public API of `pigeon_store::seen_messages` on a real
//! `SQLCipher` file: the records and what a repeat of an id is told, the caps of one sender, the
//! expiry sweep. A row that is not what the writer writes is planted in the unit tests of the
//! module; the fair share at the cap of the whole set is there too, because that cap holds more
//! rows than the five accounts of the shared mothers can hold.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod caps;
mod records;
mod support;
mod sweep;
mod watermark;
