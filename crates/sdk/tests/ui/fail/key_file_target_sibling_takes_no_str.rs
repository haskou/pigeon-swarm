// SPDX-License-Identifier: AGPL-3.0-only
//! `ProfileLock::sibling_target` takes a closed `SiblingFile`, never a suffix
//! string: with the lock of `<dir>/profile`, a suffix `x.rootkey` would name
//! the live key file of the profile `<dir>/profilex` (card PS-865, criterion
//! 7a, review SL-PS865 r2 A).
use pigeon_platform::key_files::KeyFileTarget;
use pigeon_platform::profile_lock::ProfileLock;

fn probe(lock: &mut ProfileLock) -> KeyFileTarget<'_> {
    lock.sibling_target("x.rootkey")
}

fn main() {}
