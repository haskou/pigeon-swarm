// SPDX-License-Identifier: AGPL-3.0-only
//! The planted uses of the file-ban block of `pigeon-platform`: one function each, in the order of
//! `platform-file-bans-planted.txt`, each a call.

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
pub fn rustix_fs_open() { rustix::fs::open(); }
pub fn rustix_fs_openat() { rustix::fs::openat(); }
pub fn rustix_fs_openat2() { rustix::fs::openat2(); }
pub fn rustix_fs_chmod() { rustix::fs::chmod(); }
pub fn rustix_fs_chmodat() { rustix::fs::chmodat(); }
pub fn rustix_fs_fchmod() { rustix::fs::fchmod(); }
pub fn rustix_fs_chown() { rustix::fs::chown(); }
pub fn rustix_fs_chownat() { rustix::fs::chownat(); }
pub fn rustix_fs_fchown() { rustix::fs::fchown(); }
pub fn rustix_fs_rename() { rustix::fs::rename(); }
pub fn rustix_fs_renameat() { rustix::fs::renameat(); }
pub fn rustix_fs_renameat_with() { rustix::fs::renameat_with(); }
pub fn rustix_fs_unlink() { rustix::fs::unlink(); }
pub fn rustix_fs_unlinkat() { rustix::fs::unlinkat(); }
pub fn rustix_fs_rmdir() { rustix::fs::rmdir(); }
pub fn rustix_fs_link() { rustix::fs::link(); }
pub fn rustix_fs_linkat() { rustix::fs::linkat(); }
pub fn rustix_fs_symlink() { rustix::fs::symlink(); }
pub fn rustix_fs_symlinkat() { rustix::fs::symlinkat(); }
pub fn rustix_fs_mkdir() { rustix::fs::mkdir(); }
pub fn rustix_fs_mkdirat() { rustix::fs::mkdirat(); }
pub fn rustix_fs_mknodat() { rustix::fs::mknodat(); }
pub fn rustix_fs_mkfifoat() { rustix::fs::mkfifoat(); }
pub fn rustix_fs_ftruncate() { rustix::fs::ftruncate(); }
pub fn rustix_fs_fallocate() { rustix::fs::fallocate(); }
