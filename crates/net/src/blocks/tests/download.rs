// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of a download (ADR 0009 section 2.9) over real TLS, `yamux` and
//! bulk streams. The clock is paused and only the tests move it.

mod closed;
mod ends;
mod field;
mod parts;
mod several;
mod sink;
mod stock;

use super::{
    super::{DownloadError, DownloadLimits, DownloadSettings, Refusal, WantedError, download},
    MILLISECOND, assert_same, interval,
    stand_in::{Call, Flaw, Object, Shelf},
};

/// An object of `blocks` blocks of 64 KiB, the last of which has 5 bytes.
fn object(blocks: u64) -> Object {
    Object::new(6, 16, (blocks - 1) * 65_536 + 5)
}
