// SPDX-License-Identifier: AGPL-3.0-only
//! A `StagingPromotion` cannot be built outside the platform: its fields are
//! private, so only `&mut ProfileLock` mints one (card PS-880, escape E1).
use pigeon_platform::key_files::StagingPromotion;
use pigeon_platform::profile_lock::ProfileLock;
use std::path::PathBuf;

fn probe(lock: &mut ProfileLock) -> StagingPromotion<'_> {
    StagingPromotion {
        _lock: lock,
        staging: PathBuf::from("profile.db.creating"),
        database: PathBuf::from("profile.db"),
    }
}

fn main() {}
