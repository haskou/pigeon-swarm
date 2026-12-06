// SPDX-License-Identifier: AGPL-3.0-only
//! Whether the volume of a file keeps the owner of its files.
//!
//! The permission bits prove "owner-only" only where the volume keeps an owner.
//! The Apple kernel mounts a volume with `MNT_IGNORE_OWNERSHIP` (`noowners` in
//! `mount(8)`: a disk image, an external drive unless its owners are turned on,
//! every FAT and exFAT volume) and then reports every file as owned by whoever
//! asks: each local user is the owner, so mode 0600 keeps nobody out, while the
//! bits still read 0600. On such a volume nothing proves or makes a file
//! owner-only, so the answer is the one of a target without owner-only files:
//! [`io::ErrorKind::Unsupported`], never `true`, never success (fail closed). A
//! flag that cannot be read is an error too.
//!
//! A volume that is not local (`MNT_LOCAL` clear: an SMB, AFP or NFS share) is
//! refused the same way on the Apple kernel: the mode bits it shows are the
//! client's view, and the server's own rules decide who else reads the file.
//! The flags alone are no answer there either, so three more clauses must pass:
//! the type (`f_fstypename`) must be APFS or HFS+ (a macFUSE or `FSKit` volume
//! can be mounted with `MNT_LOCAL` while its daemon decides who reads); the
//! volume must be mounted by root (`f_owner`: a user who attaches a disk image
//! or mounts a user-space file system owns the mount); and it must be on the
//! whole disk of the volume the system runs from (`f_mntfromname`, compared
//! with the one of `/`). A disk image attached with its owners on keeps the
//! owners inside it, but its bytes are a file that may be readable by every
//! local user (`hdiutil create` leaves it 0644) or sit on a share, and the
//! Apple kernel does not show that file here, so every disk image is refused,
//! whoever attached it; an external drive is refused too (fail closed).
//!
//! Linux has no `MNT_LOCAL`, so there two gates must both pass (module
//! `linux`): the type the mount table (`/proc/self/mountinfo`) names for the
//! mount of the file, found by its mount id, must be on a closed list of local
//! types whose kernel driver keeps the owner of each file and enforces the mode
//! it shows (ext2/3/4, xfs, btrfs, bcachefs, tmpfs), and the `f_type` of
//! `statfs` must be the magic of that type. A 9p share of a virtual machine
//! host passes the `f_type` of the host's volume, so the type word alone is no
//! answer. Every other type is refused the same way (fail closed): a network
//! share (NFS, SMB, CIFS), a user-space file system (FUSE, virtiofs: its daemon
//! decides), a share of a virtual machine host (9p, the `fakeowner` host share
//! of Docker Desktop), an overlay (a layer can be any of these), ZFS (an `NFSv4`
//! access control list can grant read on a 0600 file), f2fs (its extra devices
//! are not judged here), a volume without owners (FAT, exFAT), an idmapped
//! mount (its owners are mapped) and any type not known here. The devices
//! under the volume are judged too: a partition, a stacked device and the
//! members of a btrfs or bcachefs file system are followed, and a loop device
//! is refused whatever its backing file (module `linux`).
//!
//! A raw block device (a local disk, a network block device, an iSCSI or cloud
//! disk) is not judged here: who reads its blocks is the attacker with the disk
//! or a copy of it, against whom the password key derivation protects
//! (threat model section 2.2), not the mode bits.
//!
//! The flags, the type, the owner and the source are read with `statfs` (a
//! path) or `fstatfs` (an open file) through `rustix`, the Linux mount id with
//! `statx`. Every other target (Android, the other unix targets, off unix)
//! refuses every volume (module `unjudged`): nothing proves a file there
//! owner-only. What
//! this does not see: an access control list (it is not in the mount flags; the
//! macOS one is judged on the open file, `pigeon-darwin`). Notes: ADR 0008
//! section 2.10.2, `key_files/volume.rs`.

#[cfg(any(target_vendor = "apple", target_os = "linux"))]
use std::fs::File;
use std::io;
use std::path::Path;

use super::temporaries::directory_of;

/// `MNT_IGNORE_OWNERSHIP` of the Darwin `sys/mount.h`: the volume ignores the
/// ownership of its files.
#[cfg(any(test, target_vendor = "apple"))]
const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;

/// `MNT_LOCAL` of the Darwin `sys/mount.h`: the file system is stored locally.
#[cfg(any(test, target_vendor = "apple"))]
const MNT_LOCAL: u32 = 0x0000_1000;

/// The text of the refusal: no path, no secret.
#[cfg(any(test, target_vendor = "apple"))]
const OWNERLESS: &str = "the volume ignores file ownership, so no file on it is owner-only";

/// The text of the refusal of a volume that is not local: no path, no secret.
#[cfg(any(test, target_vendor = "apple"))]
const NOT_LOCAL: &str =
    "the volume is not local (a network share), so no file on it is proven owner-only";

/// The refusal of the mount flags of one volume: an unreadable flag word is its
/// own error, a volume that ignores ownership or that is not local is
/// `Unsupported`.
#[cfg(any(test, target_vendor = "apple"))]
fn refuse_ownerless(mount_flags: io::Result<u32>) -> io::Result<()> {
    let flags = mount_flags?;
    if flags & MNT_IGNORE_OWNERSHIP != 0 {
        Err(io::Error::new(io::ErrorKind::Unsupported, OWNERLESS))
    } else if flags & MNT_LOCAL == 0 {
        Err(io::Error::new(io::ErrorKind::Unsupported, NOT_LOCAL))
    } else {
        Ok(())
    }
}

/// The file systems admitted on the Apple kernel (`f_fstypename`): APFS and
/// HFS+, whose kernel drivers keep the owner of each file and enforce the mode
/// they show. Every other name is refused: a user-space file system (macFUSE,
/// an `FSKit` module) can carry `MNT_LOCAL` while its daemon decides who reads,
/// and FAT, exFAT, SMB, AFP and NFS are no answer either.
#[cfg(any(test, target_vendor = "apple"))]
const KEPT_FILE_SYSTEMS: [&[u8]; 2] = [b"apfs", b"hfs"];

/// The user id of root: the system mounts the volumes of its own disk as root,
/// a user who attaches a disk image or mounts a user-space file system is its
/// owner (`f_owner`).
#[cfg(any(test, target_vendor = "apple"))]
const ROOT_USER: u32 = 0;

/// The start of the source (`f_mntfromname`) of a volume on a disk:
/// `/dev/disk<n>`, then `s<m>` for a slice or an APFS volume.
#[cfg(any(test, target_vendor = "apple"))]
const DISK_PREFIX: &[u8] = b"/dev/disk";

/// The text of the refusal of a file system not on [`KEPT_FILE_SYSTEMS`].
#[cfg(any(test, target_vendor = "apple"))]
const NOT_A_KEPT_TYPE: &str = "the volume is not APFS or HFS+ (a user-space file system, or a type \
                               not known here to keep owners), so no file on it is proven owner-only";

/// The text of the refusal of a volume a user mounted.
#[cfg(any(test, target_vendor = "apple"))]
const MOUNTED_BY_A_USER: &str = "the volume was mounted by a user, not by the system (a disk image or \
                                 a user-space file system), so no file on it is proven owner-only";

/// The text of the refusal of a volume that is not on the disk the system runs
/// from.
#[cfg(any(test, target_vendor = "apple"))]
const NOT_THE_SYSTEM_DISK: &str = "the volume is not on the disk the system runs from (a disk image, \
                                   whose file may be readable by others or on a share, or an external \
                                   drive), so no file on it is proven owner-only";

/// What `statfs` tells about one Apple volume, the fields its judgement reads.
#[cfg(any(test, target_vendor = "apple"))]
#[derive(Debug, Clone, Copy)]
struct AppleVolume<'v> {
    /// `f_flags`: the mount flags.
    flags: u32,
    /// `f_fstypename`, up to its terminating zero.
    file_system: &'v [u8],
    /// `f_owner`: the user who mounted the volume.
    owner: u32,
    /// `f_mntfromname`, up to its terminating zero.
    source: &'v [u8],
}

/// The number of the whole disk in the source of a volume (`/dev/disk3s5` and
/// `/dev/disk3s1s1` are on disk `3`); `None` for a source that names no disk
/// (`devfs`, a share, a user-space file system).
#[cfg(any(test, target_vendor = "apple"))]
fn whole_disk(source: &[u8]) -> Option<&[u8]> {
    let rest = source.strip_prefix(DISK_PREFIX)?;
    let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let (number, after) = rest.split_at(digits);
    let names_a_slice =
        after.first() == Some(&b's') && after.get(1).is_some_and(u8::is_ascii_digit);
    (!number.is_empty() && (after.is_empty() || names_a_slice)).then_some(number)
}

/// The judgement of one Apple volume on its values, so every clause is tested
/// on every host: the flags of [`refuse_ownerless`], then a type on
/// [`KEPT_FILE_SYSTEMS`], mounted by root, on the whole disk of the volume the
/// system runs from (`system_source`, the source of `/`). The last clause
/// keeps out a disk image whatever its owners setting and whoever attached it:
/// its bytes are a file, which may be readable by every local user or sit on a
/// share, and the Apple kernel does not show that file here. It keeps out an
/// external drive too (fail closed).
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] with the fixed line of the first clause that
/// fails.
#[cfg(any(test, target_vendor = "apple"))]
fn refuse_apple_volume(volume: AppleVolume<'_>, system_source: &[u8]) -> io::Result<()> {
    refuse_ownerless(Ok(volume.flags))?;
    let refusal = if !KEPT_FILE_SYSTEMS.contains(&volume.file_system) {
        Some(NOT_A_KEPT_TYPE)
    } else if volume.owner != ROOT_USER {
        Some(MOUNTED_BY_A_USER)
    } else {
        match (whole_disk(volume.source), whole_disk(system_source)) {
            (Some(disk), Some(system_disk)) if disk == system_disk => None,
            _ => Some(NOT_THE_SYSTEM_DISK),
        }
    };
    match refusal {
        Some(text) => Err(io::Error::new(io::ErrorKind::Unsupported, text)),
        None => Ok(()),
    }
}

/// The bytes of a zero-terminated `statfs` name, up to the zero.
#[cfg(target_vendor = "apple")]
fn name_of(field: &[std::ffi::c_char]) -> Vec<u8> {
    field
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte.cast_unsigned())
        .collect()
}

/// Judges the volume `statfs` or `fstatfs` answered (module documentation),
/// against the volume of `/`.
#[cfg(target_vendor = "apple")]
fn judge_apple(volume: &rustix::fs::StatFs) -> io::Result<()> {
    let system = rustix::fs::statfs("/").map_err(io::Error::from)?;
    let file_system = name_of(&volume.f_fstypename);
    let source = name_of(&volume.f_mntfromname);
    refuse_apple_volume(
        AppleVolume {
            flags: volume.f_flags,
            file_system: &file_system,
            owner: volume.f_owner,
            source: &source,
        },
        &name_of(&system.f_mntfromname),
    )
}

/// Refuses the volume of the open `file` unless it keeps the owner of its
/// files (module documentation): the answer is about that file, not about what
/// a path names a moment later.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] on a refused volume; the error of the read
/// when the volume cannot be read (a pipe has no volume).
#[cfg(target_vendor = "apple")]
pub(crate) fn refuse_ownerless_volume_of(file: &File) -> io::Result<()> {
    judge_apple(&rustix::fs::fstatfs(file).map_err(io::Error::from)?)
}

/// Refuses the volume that holds `path` (links followed) unless it keeps the
/// owner of its files.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] on a refused volume; the error of the read
/// when the volume cannot be read (a missing path).
#[cfg(target_vendor = "apple")]
pub(crate) fn refuse_ownerless_volume_at(path: &Path) -> io::Result<()> {
    judge_apple(&rustix::fs::statfs(path).map_err(io::Error::from)?)
}

/// Refuses the volume of the directory that `path` is in, for a file that is
/// about to be created there: nothing is created on a volume that ignores file
/// ownership.
///
/// # Errors
///
/// Those of [`refuse_ownerless_volume_at`] for that directory.
pub(crate) fn refuse_ownerless_volume_of_directory_of(path: &Path) -> io::Result<()> {
    refuse_ownerless_volume_at(directory_of(path))
}

/// Refuses the volume of the open `file` unless both gates of module `linux`
/// pass and every device under it is judged: the answer is about that file,
/// not about what a path names a moment later.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] on such a volume; the error of the read when
/// the type cannot be read.
#[cfg(target_os = "linux")]
pub(crate) fn refuse_ownerless_volume_of(file: &File) -> io::Result<()> {
    use std::os::fd::AsFd as _;
    refuse_ownerless_volume_of_descriptor(file.as_fd())
}

/// Refuses the volume of the open descriptor `file` unless both gates of
/// module `linux` pass and every device under it is judged: the same answer
/// as [`refuse_ownerless_volume_of`], for a descriptor that is no [`File`]
/// (the data directory of the node, module `data_dir`).
///
/// # Errors
///
/// Those of [`refuse_ownerless_volume_of`].
#[cfg(target_os = "linux")]
pub(crate) fn refuse_ownerless_volume_of_descriptor(
    file: std::os::fd::BorrowedFd<'_>,
) -> io::Result<()> {
    linux::host().judge_file(file, 0)
}

/// Refuses the volume that holds `path` (links followed) unless both gates of
/// module `linux` pass and every device under it is judged.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] on such a volume; the error of the read when
/// the type cannot be read (a missing path).
#[cfg(target_os = "linux")]
pub(crate) fn refuse_ownerless_volume_at(path: &Path) -> io::Result<()> {
    linux::host().judge_path(path, 0)
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux")))]
pub(crate) use unjudged::{refuse_ownerless_volume_at, refuse_ownerless_volume_of};

/// The answers of a target whose volumes this crate does not judge (Android, the other unix
/// targets, every target off unix): no volume is proven to keep owners there, so every question
/// is refused (fail closed), whether or not a build for it opens a profile. Compiled in every test
/// build, so each refusal is tested on every host.
#[cfg(any(test, not(any(target_vendor = "apple", target_os = "linux"))))]
pub(crate) mod unjudged {
    use std::fs::File;
    use std::io;
    use std::path::Path;

    /// The text of the refusal: no path, no secret.
    pub(crate) const VOLUME_NOT_JUDGED: &str =
        "the volumes of this platform are not judged, so no file on them is proven owner-only";

    /// The one refusal of this target.
    fn not_judged() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, VOLUME_NOT_JUDGED)
    }

    /// No volume of this target is judged: refused.
    pub(crate) fn refuse_ownerless_volume_of(_file: &File) -> io::Result<()> {
        Err(not_judged())
    }

    /// No volume of this target is judged: refused.
    pub(crate) fn refuse_ownerless_volume_at(_path: &Path) -> io::Result<()> {
        Err(not_judged())
    }
}

#[cfg(any(test, target_os = "linux"))]
pub(crate) mod linux;

#[cfg(test)]
pub(crate) mod tests;
