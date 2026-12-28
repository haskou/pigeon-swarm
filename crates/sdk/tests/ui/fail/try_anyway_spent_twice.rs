// SPDX-License-Identifier: AGPL-3.0-only
//! A `TryAnyway` is not `Copy`: the open that takes it spends it, so a
//! second open cannot take the same one.
use std::path::Path;

use pigeon_sdk::{Profile, ProfileError, new_device_draft::ProfileEnvironment, profile::TryAnyway};

fn probe(
    path: &Path,
    environment: &ProfileEnvironment,
    try_anyway: TryAnyway,
) -> (Result<Profile, ProfileError>, Result<Profile, ProfileError>) {
    let first = Profile::open_existing_anyway_in(path, b"password", environment, try_anyway);
    let second = Profile::open_existing_anyway_in(path, b"password", environment, try_anyway);
    (first, second)
}

fn main() {}
