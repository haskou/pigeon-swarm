// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the factor `disallowed-methods` of `clippy.toml` (card
//! PS-863): calls the raw output of a factor source and reads its bytes, so clippy
//! must report exactly one `disallowed_methods` error per call (2).
//! `tests/clippy_disallowed.rs` runs it and fails on any other count. Never part of
//! a normal build (it needs the `lint-negative-controls` feature) and never run.
#![allow(
    clippy::missing_panics_doc,
    reason = "throwaway negative control, never run"
)]

use pigeon_platform::keystore::{FactorSource, HardwareInput, KeyLocator, RawOutput};

fn read_raw(
    source: &dyn FactorSource,
    locator: &KeyLocator,
    input: HardwareInput<'_>,
    raw: &mut RawOutput,
) {
    let _ = source.raw_output(locator, input, raw);
    let _ = raw.bytes();
}

fn main() {
    let _: fn(&dyn FactorSource, &KeyLocator, HardwareInput<'_>, &mut RawOutput) = read_raw;
}
