// SPDX-License-Identifier: AGPL-3.0-only
//! The planted uses of the sdk file bans: the 32 forms of the `file bans` block
//! and the 5 forms of the `attempt bans` block of `crates/sdk/clippy.toml`, one
//! function each, in the order of
//! `file-bans-planted.txt`.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::path::Path;

use pigeon_platform::key_files::{
    self, KeyFileTarget, KeyLocator, PreparedLocator, RecordedAttempt, SiblingFile, StagingPromotion,
};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::database::{Database, DatabaseKey};

pub fn fs_write(p: &Path) { let _ = fs::write(p, b""); }
pub fn fs_remove_file(p: &Path) { let _ = fs::remove_file(p); }
pub fn fs_remove_dir(p: &Path) { let _ = fs::remove_dir(p); }
pub fn fs_remove_dir_all(p: &Path) { let _ = fs::remove_dir_all(p); }
pub fn fs_rename(p: &Path) { let _ = fs::rename(p, p); }
pub fn fs_copy(p: &Path) { let _ = fs::copy(p, p); }
pub fn fs_hard_link(p: &Path) { let _ = fs::hard_link(p, p); }
pub fn fs_soft_link(p: &Path) { let _ = fs::soft_link(p, p); }
pub fn fs_create_dir(p: &Path) { let _ = fs::create_dir(p); }
pub fn fs_create_dir_all(p: &Path) { let _ = fs::create_dir_all(p); }
pub fn fs_set_permissions(p: &Path) {
    let permissions = fs::metadata(p).unwrap().permissions();
    let _ = fs::set_permissions(p, permissions);
}
pub fn file_create(p: &Path) { let _ = File::create(p); }
pub fn file_create_new(p: &Path) { let _ = File::create_new(p); }
pub fn file_set_permissions(file: &File, p: &Path) {
    let permissions = fs::metadata(p).unwrap().permissions();
    let _ = file.set_permissions(permissions);
}
pub fn open_options_open(p: &Path) { let _ = OpenOptions::new().open(p); }
pub fn dir_builder_create(p: &Path) { let _ = DirBuilder::new().create(p); }
pub fn unix_symlink(p: &Path) { let _ = std::os::unix::fs::symlink(p, p); }
pub fn unix_chown(p: &Path) { let _ = std::os::unix::fs::chown(p, None, None); }
pub fn unix_lchown(p: &Path) { let _ = std::os::unix::fs::lchown(p, None, None); }
pub fn unix_fchown(file: &File) { let _ = std::os::unix::fs::fchown(file, None, None); }
pub fn lock_sibling_target(lock: &mut ProfileLock) { let _ = lock.sibling_target(SiblingFile::KeyFile); }
pub fn lock_database_target(lock: &mut ProfileLock) { let _ = lock.database_target(); }
pub fn key_files_write_atomically(target: KeyFileTarget<'_>) { let _ = key_files::write_atomically(target, b""); }
pub fn key_files_create_new_atomically(target: KeyFileTarget<'_>) { let _ = key_files::create_new_atomically(target, b""); }
pub fn key_files_remove(target: KeyFileTarget<'_>) { let _ = key_files::remove(target); }
pub fn key_files_create_new_private(p: &Path) { let _ = key_files::create_new_private(p); }
pub fn key_files_restrict_to_owner(p: &Path) { let _ = key_files::restrict_to_owner(p); }
pub fn sibling_file_suffix() { let _ = SiblingFile::KeyFile.suffix(); }
pub fn lock_staging_promotion(lock: &mut ProfileLock) { let _ = lock.staging_promotion(); }
pub fn key_files_promote_staging(promotion: StagingPromotion<'_>) { let _ = key_files::promote_staging(promotion); }
pub fn database_create(p: &Path, key: &DatabaseKey) { let _ = Database::create(p, key); }
pub fn database_open(p: &Path, key: &DatabaseKey) { let _ = Database::open(p, key); }
pub fn key_files_record_attempt(target: KeyFileTarget<'_>) { let _ = key_files::record_attempt(target, PreparedLocator); }
pub fn key_files_retire_attempts(target: KeyFileTarget<'_>) { let _ = key_files::retire_attempts(target, &[KeyLocator]); }
pub fn key_files_record_superseded_name(target: KeyFileTarget<'_>) { let _ = key_files::record_superseded_name(target, &KeyLocator); }
pub fn key_files_remove_attempts_anyway(target: KeyFileTarget<'_>) { let _ = key_files::remove_attempts_anyway(target, &[KeyLocator]); }
pub fn recorded_attempt_lock_mut(attempt: &mut RecordedAttempt<'_>) { let _ = attempt.lock_mut(); }
