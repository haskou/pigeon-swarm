// SPDX-License-Identifier: AGPL-3.0-only
//! The `zbus_message` target: the bytes of one frame through the parser of the adapter's socket reader
//! ([`frame::decode`]), then oracle O1 on its header strings and on the body decoded by every reply type
//! of the adapter ([`header_oracle`]).
//!
//! Input layout: byte 0 bit 0 picks the byte order the parser is told (0 little, 1 big); the rest is the
//! frame. A frame whose own first byte names the other order is refused by the parser, which is a case
//! of its own (holder case 3).

use zbus::wire::Endian;

use crate::breach::raise_first;
use crate::frame;
use crate::header_oracle;

/// The byte order input byte 0 picks.
#[must_use]
pub const fn endian_of_selector(selector: u8) -> Endian {
    if selector & 1 == 0 {
        Endian::Little
    } else {
        Endian::Big
    }
}

/// The selector byte of `endian`, for the seeds.
#[must_use]
pub const fn selector_of(endian: Endian) -> u8 {
    match endian {
        Endian::Little => 0,
        Endian::Big => 1,
    }
}

/// Parses one input; a frame that parses goes through O1, and a breach panics on this thread.
pub fn run(bytes: &[u8]) {
    let Some((selector, frame_bytes)) = bytes.split_first() else {
        return;
    };
    if let Ok(message) = frame::decode(frame_bytes, endian_of_selector(*selector)) {
        raise_first(header_oracle::check_frame(&message));
    }
}

/// Replays one input the way the product's socket reader hands its frame bytes to the parser: the
/// bytes after byte 0 are cut into frames at the length each primary header declares
/// ([`frame::split_frames`], the cut of `zbus` 6.9.0 `PrimaryHeader::parse_with_len`), each frame is
/// parsed in the byte order it names itself, and each frame that parses goes through O1; returns how
/// many did.
///
/// This is the reachability step of the crash rule (`docs/security/fuzzing.md`, "Crash rule"): an abort
/// of [`run`] on frame bytes whose length is not their [`frame::frame_length`] is ranked by its class
/// only when it reproduces here. [`run`] itself keeps feeding the raw bytes.
#[must_use]
pub fn run_through_reader(bytes: &[u8]) -> usize {
    let Some((_, frame_bytes)) = bytes.split_first() else {
        return 0;
    };
    let mut checked = 0;
    for message in frame::split_frames(frame_bytes).into_iter().flatten() {
        raise_first(header_oracle::check_frame(&message));
        checked += 1;
    }
    checked
}
