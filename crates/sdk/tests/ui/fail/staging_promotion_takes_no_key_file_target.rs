// SPDX-License-Identifier: AGPL-3.0-only
//! The promotion port takes a `StagingPromotion`, never a `KeyFileTarget`: a
//! target of the staging file names one file, not the pair the rename needs
//! (card PS-880, escape E2).
use pigeon_platform::key_files::SiblingFile;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{FileSystem, PlatformFiles};

fn probe(lock: &mut ProfileLock) {
    let _ = PlatformFiles.promote_staging(lock.sibling_target(SiblingFile::Staging));
}

fn main() {}
