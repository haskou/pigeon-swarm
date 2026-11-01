// SPDX-License-Identifier: AGPL-3.0-only
//! A `KeyFileTarget` is not `AsRef<Path>`: it cannot stand in for a path to a
//! `std::fs` call (card PS-865, finding E1).
use pigeon_platform::profile_lock::ProfileLock;
use std::path::Path;

fn takes_a_path(_: impl AsRef<Path>) {}

fn probe(lock: &mut ProfileLock) {
    takes_a_path(lock.database_target());
}

fn main() {}
