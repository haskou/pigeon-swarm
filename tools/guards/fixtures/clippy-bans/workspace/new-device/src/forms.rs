// SPDX-License-Identifier: AGPL-3.0-only
//! The planted uses of the new-device ban block (ADR 0004 section 12): one function each, in the order of
//! `new-device-planted.txt`. A type is planted as a parameter, a method or function as a call; a
//! call that needs a value of a banned type takes it by inference or by a trait bound, so the
//! type is named once only.

use std::path::Path;

pub fn fs_canonicalize(p: &Path) { let _ = std::fs::canonicalize(p); }
pub fn fs_copy(p: &Path) { let _ = std::fs::copy(p, p); }
pub fn fs_create_dir(p: &Path) { let _ = std::fs::create_dir(p); }
pub fn fs_create_dir_all(p: &Path) { let _ = std::fs::create_dir_all(p); }
pub fn fs_exists(p: &Path) { let _ = std::fs::exists(p); }
pub fn fs_hard_link(p: &Path) { let _ = std::fs::hard_link(p, p); }
pub fn fs_metadata(p: &Path) { let _ = std::fs::metadata(p); }
pub fn fs_read(p: &Path) { let _ = std::fs::read(p); }
pub fn fs_read_dir(p: &Path) { let _ = std::fs::read_dir(p); }
pub fn fs_read_link(p: &Path) { let _ = std::fs::read_link(p); }
pub fn fs_read_to_string(p: &Path) { let _ = std::fs::read_to_string(p); }
pub fn fs_remove_dir(p: &Path) { let _ = std::fs::remove_dir(p); }
pub fn fs_remove_dir_all(p: &Path) { let _ = std::fs::remove_dir_all(p); }
pub fn fs_remove_file(p: &Path) { let _ = std::fs::remove_file(p); }
pub fn fs_rename(p: &Path) { let _ = std::fs::rename(p, p); }
pub fn fs_set_permissions(p: &Path) { let _ = |permissions| std::fs::set_permissions(p, permissions); }
pub fn fs_soft_link(p: &Path) { let _ = std::fs::soft_link(p, p); }
pub fn fs_symlink_metadata(p: &Path) { let _ = std::fs::symlink_metadata(p); }
pub fn fs_write(p: &Path) { let _ = std::fs::write(p, b""); }
pub fn os_unix_fs_chown(p: &Path) { let _ = std::os::unix::fs::chown(p, None, None); }
pub fn os_unix_fs_chroot(p: &Path) { let _ = std::os::unix::fs::chroot(p); }
pub fn os_unix_fs_fchown(file: impl std::os::fd::AsFd) { let _ = std::os::unix::fs::fchown(file, None, None); }
pub fn os_unix_fs_lchown(p: &Path) { let _ = std::os::unix::fs::lchown(p, None, None); }
pub fn os_unix_fs_symlink(p: &Path) { let _ = std::os::unix::fs::symlink(p, p); }
pub fn path_path_canonicalize(p: &Path) { let _ = p.canonicalize(); }
pub fn path_path_exists(p: &Path) { let _ = p.exists(); }
pub fn path_path_is_dir(p: &Path) { let _ = p.is_dir(); }
pub fn path_path_is_file(p: &Path) { let _ = p.is_file(); }
pub fn path_path_is_symlink(p: &Path) { let _ = p.is_symlink(); }
pub fn path_path_metadata(p: &Path) { let _ = p.metadata(); }
pub fn path_path_read_dir(p: &Path) { let _ = p.read_dir(); }
pub fn path_path_read_link(p: &Path) { let _ = p.read_link(); }
pub fn path_path_symlink_metadata(p: &Path) { let _ = p.symlink_metadata(); }
pub fn path_path_try_exists(p: &Path) { let _ = p.try_exists(); }
pub fn ty_fs_dirbuilder(_: Option<std::fs::DirBuilder>) {}
pub fn ty_fs_direntry(_: Option<std::fs::DirEntry>) {}
pub fn ty_fs_file(_: Option<std::fs::File>) {}
pub fn ty_fs_filetimes(_: Option<std::fs::FileTimes>) {}
pub fn ty_fs_filetype(_: Option<std::fs::FileType>) {}
pub fn ty_fs_metadata(_: Option<std::fs::Metadata>) {}
pub fn ty_fs_openoptions(_: Option<std::fs::OpenOptions>) {}
pub fn ty_fs_permissions(_: Option<std::fs::Permissions>) {}
pub fn ty_fs_readdir(_: Option<std::fs::ReadDir>) {}
pub fn ty_process_child(_: Option<std::process::Child>) {}
pub fn ty_process_command(_: Option<std::process::Command>) {}
pub fn ty_crypto_seed(_: Option<pigeon_crypto::seed::Seed>) {}
// The type `Seed` is banned in this crate too, and a path that names it is a second hit of that row, so
// the parsers are planted through a spelling of the same type that the type row does not report.
pub fn crypto_seed_from_provisioning() { let _ = pigeon_crypto::seed::SeedSpelling::from_provisioning(b""); }
pub fn crypto_seed_parse_typed() { let _ = pigeon_crypto::seed::SeedSpelling::parse_typed(""); }
pub fn core_account_seed(account: &pigeon_core::account::Account) { let _ = account.seed(); }
pub fn crypto_session_record_from_stored_bytes() { let _ = pigeon_crypto::session::record::ExportedSessionRecord::from_stored_bytes(Vec::new()); }
