// SPDX-License-Identifier: AGPL-3.0-only
//! The item paths of `rustix::fs` that the file-ban block of `crates/platform` names, each a function
//! that does nothing, in the order of `platform-file-bans-planted.txt`.

/// `rustix::fs`.
pub mod fs {
    /// `rustix::fs::open`.
    pub fn open() {}
    /// `rustix::fs::openat`.
    pub fn openat() {}
    /// `rustix::fs::openat2`.
    pub fn openat2() {}
    /// `rustix::fs::chmod`.
    pub fn chmod() {}
    /// `rustix::fs::chmodat`.
    pub fn chmodat() {}
    /// `rustix::fs::fchmod`.
    pub fn fchmod() {}
    /// `rustix::fs::chown`.
    pub fn chown() {}
    /// `rustix::fs::chownat`.
    pub fn chownat() {}
    /// `rustix::fs::fchown`.
    pub fn fchown() {}
    /// `rustix::fs::rename`.
    pub fn rename() {}
    /// `rustix::fs::renameat`.
    pub fn renameat() {}
    /// `rustix::fs::renameat_with`.
    pub fn renameat_with() {}
    /// `rustix::fs::unlink`.
    pub fn unlink() {}
    /// `rustix::fs::unlinkat`.
    pub fn unlinkat() {}
    /// `rustix::fs::rmdir`.
    pub fn rmdir() {}
    /// `rustix::fs::link`.
    pub fn link() {}
    /// `rustix::fs::linkat`.
    pub fn linkat() {}
    /// `rustix::fs::symlink`.
    pub fn symlink() {}
    /// `rustix::fs::symlinkat`.
    pub fn symlinkat() {}
    /// `rustix::fs::mkdir`.
    pub fn mkdir() {}
    /// `rustix::fs::mkdirat`.
    pub fn mkdirat() {}
    /// `rustix::fs::mknodat`.
    pub fn mknodat() {}
    /// `rustix::fs::mkfifoat`.
    pub fn mkfifoat() {}
    /// `rustix::fs::ftruncate`.
    pub fn ftruncate() {}
    /// `rustix::fs::fallocate`.
    pub fn fallocate() {}
}
