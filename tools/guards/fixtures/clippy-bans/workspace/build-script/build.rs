// SPDX-License-Identifier: AGPL-3.0-only
//! A banned type in a build script: clippy must report it exactly once, in the
//! unit `custom-build:build-script-build`.
#![allow(unused, reason = "throwaway fixture")]

use randomness_versions as _;

fn main() {
    let _ = argon2::ParamsBuilder::new();
}
