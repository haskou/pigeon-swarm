// SPDX-License-Identifier: AGPL-3.0-only
//! A prepared name cannot be duplicated, so one name is recorded once (PS-967 T3).
use pigeon_platform::keystore::PreparedLocator;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<PreparedLocator>();
}
