// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the key-file `disallowed-methods` of `clippy.toml` (card
//! PS-868): mints the targets of a profile lock, calls every mutator of
//! `pigeon_platform::key_files` and renders the suffix of a sibling file, then
//! mints the promotion of the staging database and promotes it (card PS-880,
//! through the re-export `key_files::promote_staging`), then records and retires an
//! attempt and reborrows the lock of a recorded attempt (card PS-967, SL-HOLD-PS967
//! 8/6), then lists a superseded T1 name (card PS-843, SL-HOLD-PS843-r2 2/6 W2), then
//! drops attempt names for a remove-anyway (card PS-1338, SL-HOLD-PS969 H5), so
//! clippy must report exactly one `disallowed_methods` error per call (15).
//! `tests/clippy_disallowed.rs` runs it and fails on any other count. Never part of
//! a normal build (it needs the `lint-negative-controls` feature) and never run.
#![allow(
    clippy::missing_panics_doc,
    reason = "throwaway negative control, never run"
)]

use std::path::Path;

use pigeon_platform::{
    key_files::{self, KeyFileTarget, RecordedAttempt, SiblingFile, StagingPromotion},
    keystore::{KeyLocator, PreparedLocator},
    profile_lock::ProfileLock,
};

fn mint_and_write(
    lock: &mut ProfileLock,
    path: &Path,
    (written, created, removed): (KeyFileTarget<'_>, KeyFileTarget<'_>, KeyFileTarget<'_>),
) {
    let _ = lock.sibling_target(SiblingFile::KeyFile);
    let _ = lock.database_target();
    let _ = key_files::write_atomically(written, b"");
    let _ = key_files::create_new_atomically(created, b"");
    let _ = key_files::remove(removed);
    let _ = key_files::create_new_private(path);
    let _ = key_files::restrict_to_owner(path);
    let _ = SiblingFile::KeyFile.suffix();
}

fn mint_and_promote(lock: &mut ProfileLock, promotion: StagingPromotion<'_>) {
    let _ = lock.staging_promotion();
    let _ = key_files::promote_staging(promotion);
}

fn record_retire_and_reborrow(
    attempt: &mut RecordedAttempt<'_>,
    (recorded, retired): (KeyFileTarget<'_>, KeyFileTarget<'_>),
    prepared: PreparedLocator,
) {
    let _ = key_files::record_attempt(recorded, prepared);
    let _ = key_files::retire_attempts(retired, &[]);
    let _ = attempt.lock_mut();
}

fn list_a_superseded_name(listed: KeyFileTarget<'_>, name: &KeyLocator) {
    let _ = key_files::record_superseded_name(listed, name);
}

fn remove_attempts_anyway(dropped: KeyFileTarget<'_>, names: &[KeyLocator]) {
    let _ = key_files::remove_attempts_anyway(dropped, names);
}

fn main() {
    let _: fn(&mut ProfileLock, &Path, (KeyFileTarget<'_>, KeyFileTarget<'_>, KeyFileTarget<'_>)) =
        mint_and_write;
    let _: fn(&mut ProfileLock, StagingPromotion<'_>) = mint_and_promote;
    let _: fn(&mut RecordedAttempt<'_>, (KeyFileTarget<'_>, KeyFileTarget<'_>), PreparedLocator) =
        record_retire_and_reborrow;
    let _: fn(KeyFileTarget<'_>, &KeyLocator) = list_a_superseded_name;
    let _: fn(KeyFileTarget<'_>, &[KeyLocator]) = remove_attempts_anyway;
}
