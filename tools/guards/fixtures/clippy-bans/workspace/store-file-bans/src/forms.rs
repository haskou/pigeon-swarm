// SPDX-License-Identifier: AGPL-3.0-only
//! The planted uses of the file-ban block of `pigeon-store`: one function each, in the order of
//! `store-file-bans-planted.txt`, each a call. The `rusqlite` plants call the stub `deps/rusqlite`.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::path::Path;
use std::process::Command;

pub fn fs_write(p: &Path) { let _ = fs::write(p, b""); }
pub fn fs_rename(p: &Path) { let _ = std::fs::rename(p, p); }
pub fn fs_copy(p: &Path) { let _ = fs::copy(p, p); }
pub fn fs_hard_link(p: &Path) { let _ = std::fs::hard_link(p, p); }
pub fn fs_soft_link(p: &Path) { let _ = fs::soft_link(p, p); }
pub fn fs_remove_file(p: &Path) { let _ = fs::remove_file(p); }
pub fn fs_remove_dir(p: &Path) { let _ = fs::remove_dir(p); }
pub fn fs_remove_dir_all(p: &Path) { let _ = fs::remove_dir_all(p); }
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
pub fn process_command_new() { let _ = Command::new("mv"); }
pub fn connection_open(p: &Path) { let _ = rusqlite::Connection::open(p); }
pub fn connection_open_with_flags(p: &Path) { let _ = rusqlite::Connection::open_with_flags(p, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE); }
pub fn connection_open_with_flags_and_vfs(p: &Path) { let _ = rusqlite::Connection::open_with_flags_and_vfs(p, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE, "unix"); }
pub fn connection_open_in_memory() { let _ = rusqlite::Connection::open_in_memory(); }
pub fn connection_open_in_memory_with_flags() { let _ = rusqlite::Connection::open_in_memory_with_flags(rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE); }
pub fn connection_open_in_memory_with_flags_and_vfs() { let _ = rusqlite::Connection::open_in_memory_with_flags_and_vfs(rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE, "unix"); }
pub fn connection_set_limit(c: &rusqlite::Connection) { let _ = c.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_ATTACHED, 0); }
