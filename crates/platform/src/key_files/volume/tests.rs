// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the volume check: the Apple predicate over the mount flags
//! (`noowners`, not local) on every host; the real read on an Apple host (a
//! volume that keeps owners passes, a pipe and a missing path are errors) and
//! on a Linux host (the temporary directory passes, `/proc`, a type off the
//! list, is refused, a missing path is an error). The two Linux gates and the
//! judgement of the devices are tested in `linux/tests.rs`, the callers in
//! `key_files.rs`, `profile_lock.rs`, `read/tests.rs` and `data_dir/tests.rs`.
//! No test mounts a volume: the two tests on a real `noowners` volume (here and
//! in `profile_lock`) are `#[ignore]` and run by hand on a disk image that the
//! developer mounts first (`docs/dev.md`, "Native macOS run").

use std::io;

use super::{
    AppleVolume, MNT_IGNORE_OWNERSHIP, MNT_LOCAL, MOUNTED_BY_A_USER, NOT_A_KEPT_TYPE, NOT_LOCAL,
    NOT_THE_SYSTEM_DISK, OWNERLESS, refuse_apple_volume, refuse_ownerless, whole_disk,
};

/// The flag words `statfs` gave on macOS 27.2: a disk image mounted
/// `noowners` (APFS, then exFAT) and the data volume of the system.
const APFS_IMAGE_WITHOUT_OWNERS: u32 = 0x04b0_9218;
const EXFAT_IMAGE: u32 = 0x1030_1218;
const SYSTEM_DATA_VOLUME: u32 = 0x0490_9080;

#[test]
fn the_flags_are_the_ones_of_the_darwin_mount_header() {
    assert_eq!(MNT_IGNORE_OWNERSHIP, 0x0020_0000);
    assert_eq!(MNT_LOCAL, 0x0000_1000);
}

#[test]
fn a_volume_that_ignores_ownership_is_refused_as_unsupported() {
    for flags in [
        MNT_IGNORE_OWNERSHIP,
        APFS_IMAGE_WITHOUT_OWNERS,
        EXFAT_IMAGE,
        u32::MAX,
    ] {
        let refusal = refuse_ownerless(Ok(flags)).expect_err("no owner on this volume");
        assert_eq!(refusal.kind(), io::ErrorKind::Unsupported, "{flags:#x}");
        assert_eq!(refusal.to_string(), OWNERLESS, "{flags:#x}");
    }
}

#[test]
fn a_local_volume_that_keeps_ownership_passes() {
    for flags in [MNT_LOCAL, SYSTEM_DATA_VOLUME, !MNT_IGNORE_OWNERSHIP] {
        refuse_ownerless(Ok(flags)).expect("the volume keeps its owners");
    }
}

/// A volume that is not local (an SMB or NFS share) shows mode bits that the
/// server's own rules need not follow: refused like one without owners.
#[test]
fn a_volume_that_is_not_local_is_refused_as_unsupported() {
    for flags in [
        0,
        SYSTEM_DATA_VOLUME & !MNT_LOCAL,
        !(MNT_IGNORE_OWNERSHIP | MNT_LOCAL),
    ] {
        let refusal = refuse_ownerless(Ok(flags)).expect_err("not a local volume");
        assert_eq!(refusal.kind(), io::ErrorKind::Unsupported, "{flags:#x}");
        assert_eq!(refusal.to_string(), NOT_LOCAL, "{flags:#x}");
    }
}

/// Fail closed: flags that cannot be read never pass, and the error is the
/// one of the read.
#[test]
fn flags_that_cannot_be_read_are_the_error_of_the_read() {
    let unreadable = io::Error::from(io::ErrorKind::PermissionDenied);
    let refusal = refuse_ownerless(Err(unreadable)).expect_err("no flags, no pass");
    assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
}

/// The flag word, owner and sources `statfs` gave on macOS 27.2 for an APFS disk
/// image a user attached with `hdiutil attach -owners on` (no `noowners`).
const APFS_IMAGE_WITH_OWNERS: u32 = 0x0490_9218;
const SYSTEM_SOURCE: &[u8] = b"/dev/disk3s1s1";
const DATA_SOURCE: &[u8] = b"/dev/disk3s5";
const IMAGE_SOURCE: &[u8] = b"/dev/disk5s1";
const USER: u32 = 501;
const ROOT: u32 = 0;

/// The data volume of the system as `statfs` showed it: the control every
/// refusal below changes one field of.
fn data_volume() -> AppleVolume<'static> {
    AppleVolume {
        flags: SYSTEM_DATA_VOLUME,
        file_system: b"apfs",
        owner: ROOT,
        source: DATA_SOURCE,
    }
}

fn apple_refusal(volume: AppleVolume<'_>, system: &[u8]) -> String {
    let refusal = refuse_apple_volume(volume, system).expect_err("refused");
    assert_eq!(refusal.kind(), io::ErrorKind::Unsupported);
    refusal.to_string()
}

#[test]
fn the_data_volume_of_the_system_passes_and_so_does_hfs_on_the_system_disk() {
    refuse_apple_volume(data_volume(), SYSTEM_SOURCE).expect("the data volume");
    refuse_apple_volume(
        AppleVolume {
            source: SYSTEM_SOURCE,
            ..data_volume()
        },
        SYSTEM_SOURCE,
    )
    .expect("the system volume itself");
    refuse_apple_volume(
        AppleVolume {
            file_system: b"hfs",
            source: b"/dev/disk3",
            ..data_volume()
        },
        SYSTEM_SOURCE,
    )
    .expect("HFS+ on the system disk");
}

/// The flags are judged first: a `noowners` or a non-local volume keeps its
/// own refusal whatever the other fields say.
#[test]
fn the_flags_are_judged_before_the_other_clauses() {
    let without_owners = AppleVolume {
        flags: APFS_IMAGE_WITHOUT_OWNERS,
        ..data_volume()
    };
    assert_eq!(apple_refusal(without_owners, SYSTEM_SOURCE), OWNERLESS);
    let not_local = AppleVolume {
        flags: SYSTEM_DATA_VOLUME & !MNT_LOCAL,
        file_system: b"smbfs",
        ..data_volume()
    };
    assert_eq!(apple_refusal(not_local, SYSTEM_SOURCE), NOT_LOCAL);
}

/// A user-space file system mounted with `-o local` (macFUSE), an `FSKit`
/// module or any type not known to keep owners is refused, even local and
/// mounted by root on the system disk.
#[test]
fn a_local_volume_of_a_type_off_the_list_is_refused() {
    for file_system in [
        b"macfuse".as_slice(),
        b"osxfuse",
        b"fskit",
        b"msdos",
        b"exfat",
        b"smbfs",
        b"nfs",
        b"apfs2",
        b"apf",
        b"",
    ] {
        let volume = AppleVolume {
            file_system,
            ..data_volume()
        };
        assert_eq!(
            apple_refusal(volume, SYSTEM_SOURCE),
            NOT_A_KEPT_TYPE,
            "{file_system:?}"
        );
    }
}

/// The disk image of the repro: attached by a user with its owners on, so the
/// flags pass; it is refused because a user mounted it.
#[test]
fn a_volume_a_user_mounted_is_refused() {
    let image = AppleVolume {
        flags: APFS_IMAGE_WITH_OWNERS,
        file_system: b"apfs",
        owner: USER,
        source: IMAGE_SOURCE,
    };
    refuse_ownerless(Ok(APFS_IMAGE_WITH_OWNERS)).expect("control: the flags alone pass");
    assert_eq!(apple_refusal(image, SYSTEM_SOURCE), MOUNTED_BY_A_USER);
    let on_the_system_disk = AppleVolume {
        owner: USER,
        ..data_volume()
    };
    assert_eq!(
        apple_refusal(on_the_system_disk, SYSTEM_SOURCE),
        MOUNTED_BY_A_USER
    );
}

/// A disk image root attached (or an external drive) passes every other
/// clause and is refused because it is not on the disk the system runs from;
/// so is a source that names no disk, and a system source that names none.
#[test]
fn a_volume_off_the_system_disk_is_refused() {
    for source in [
        IMAGE_SOURCE,
        b"/dev/disk30s5".as_slice(),
        b"/dev/disk",
        b"/dev/disks3",
        b"/dev/disk3x",
        b"/dev/disk3s",
        b"disk3s5",
        b"devfs",
        b"",
    ] {
        let volume = AppleVolume {
            source,
            ..data_volume()
        };
        assert_eq!(
            apple_refusal(volume, SYSTEM_SOURCE),
            NOT_THE_SYSTEM_DISK,
            "{source:?}"
        );
    }
    for system in [b"devfs".as_slice(), b"", b"/dev/disk"] {
        assert_eq!(
            apple_refusal(data_volume(), system),
            NOT_THE_SYSTEM_DISK,
            "{system:?}"
        );
    }
}

#[test]
fn the_whole_disk_is_the_number_after_the_prefix() {
    assert_eq!(whole_disk(b"/dev/disk3s1s1"), Some(b"3".as_slice()));
    assert_eq!(whole_disk(b"/dev/disk3s5"), Some(b"3".as_slice()));
    assert_eq!(whole_disk(b"/dev/disk12"), Some(b"12".as_slice()));
    for source in [
        b"/dev/disk".as_slice(),
        b"/dev/disks1",
        b"/dev/disk3s",
        b"/dev/disk3sx",
        b"/dev/disk3a",
        b"/dev/rdisk3",
        b"x/dev/disk3",
    ] {
        assert_eq!(whole_disk(source), None, "{source:?}");
    }
}

/// Fail closed: a target whose volumes are not judged (Android, the other unix targets, off unix)
/// refuses every volume, for an open file and for a path, with a fixed line. Run on every host,
/// so the answer is seen where the target itself runs no test.
#[test]
fn a_target_whose_volumes_are_not_judged_refuses_every_volume() {
    use super::unjudged::{self, VOLUME_NOT_JUDGED};
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("file");
    crate::test_files::write(&path, b"x").expect("write");
    let file = std::fs::File::open(&path).expect("open");
    for refusal in [
        unjudged::refuse_ownerless_volume_of(&file),
        unjudged::refuse_ownerless_volume_at(&path),
    ] {
        let refusal = refusal.expect_err("no volume is judged on this target");
        assert_eq!(refusal.kind(), io::ErrorKind::Unsupported);
        assert_eq!(refusal.to_string(), VOLUME_NOT_JUDGED);
    }
}

/// The refusals name no path and no file.
#[test]
fn the_refusals_are_fixed_lines() {
    assert_eq!(
        OWNERLESS,
        "the volume ignores file ownership, so no file on it is owner-only"
    );
    assert_eq!(
        NOT_LOCAL,
        "the volume is not local (a network share), so no file on it is proven owner-only"
    );
    for text in [NOT_A_KEPT_TYPE, MOUNTED_BY_A_USER, NOT_THE_SYSTEM_DISK] {
        assert!(
            text.ends_with("so no file on it is proven owner-only"),
            "{text}"
        );
        assert!(!text.contains('/'), "{text}");
    }
}

/// The real read on an Apple host, by path and on the open file: a temporary
/// directory is on a volume that keeps its owners, and both reads see a mounted
/// volume (the control: a read that returned no flags would pass too).
#[cfg(target_vendor = "apple")]
#[test]
fn the_volume_of_a_temporary_directory_keeps_its_owners() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("file");
    crate::test_files::write(&path, b"x").expect("write");
    let file = std::fs::File::open(&path).expect("open");

    let by_path = rustix::fs::statfs(&path).expect("statfs").f_flags;
    let by_file = rustix::fs::fstatfs(&file).expect("fstatfs").f_flags;
    assert_ne!(by_path, 0);
    assert_eq!(by_path, by_file);
    assert_eq!(by_path & MNT_IGNORE_OWNERSHIP, 0);

    super::refuse_ownerless_volume_at(&path).expect("by path");
    super::refuse_ownerless_volume_at(directory.path()).expect("the directory");
    super::refuse_ownerless_volume_of(&file).expect("the open file");
}

/// Fail closed on an Apple host: an open file with no volume to ask (a pipe)
/// is the error of the read, never a pass.
#[cfg(target_vendor = "apple")]
#[test]
fn an_open_file_without_a_volume_is_an_error_not_a_pass() {
    let (reader, _writer) = std::io::pipe().expect("pipe");
    let pipe = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
    super::refuse_ownerless_volume_of(&pipe).expect_err("a pipe has no volume");
}

/// Fail closed on an Apple host: a path with no volume to ask is an error.
#[cfg(target_vendor = "apple")]
#[test]
fn a_missing_path_is_an_error_not_a_pass() {
    let directory = tempfile::tempdir().expect("tempdir");
    let refusal = super::refuse_ownerless_volume_at(&directory.path().join("missing"))
        .expect_err("nothing to ask");
    assert_eq!(refusal.kind(), io::ErrorKind::NotFound);
}

/// The real read on an Apple host refuses a mounted volume of a type off the
/// list: `/dev` (devfs) is mounted on every Apple host, local and with its
/// owners kept, so only the type clause refuses it. Asked by path, by the
/// directory of a path, and on the open file.
#[cfg(target_vendor = "apple")]
#[test]
fn a_real_volume_of_another_type_is_refused_on_an_apple_host() {
    let null = std::path::Path::new("/dev/null");
    let flags = rustix::fs::statfs(null).expect("statfs").f_flags;
    assert_eq!(
        flags & MNT_IGNORE_OWNERSHIP,
        0,
        "control: devfs keeps owners"
    );
    let file = std::fs::File::open(null).expect("open");
    for refusal in [
        super::refuse_ownerless_volume_at(null).expect_err("devfs"),
        super::refuse_ownerless_volume_of_directory_of(null).expect_err("the directory /dev"),
        super::refuse_ownerless_volume_of(&file).expect_err("devfs, open file"),
    ] {
        assert_eq!(refusal.kind(), io::ErrorKind::Unsupported);
        assert_eq!(refusal.to_string(), super::NOT_A_KEPT_TYPE);
    }
}

/// The real read on a Linux host, by path and on the open file: the temporary
/// directory of the test is on a known local type and both reads agree.
#[cfg(target_os = "linux")]
#[test]
fn the_volume_of_a_temporary_directory_is_a_known_local_type() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("file");
    crate::test_files::write(&path, b"x").expect("write");
    let file = std::fs::File::open(&path).expect("open");

    super::refuse_ownerless_volume_at(&path).expect("by path");
    super::refuse_ownerless_volume_at(directory.path()).expect("the directory");
    super::refuse_ownerless_volume_of(&file).expect("the open file");
}

/// The real read on a Linux host refuses a volume of a type not on the list:
/// `/proc` (procfs) is mounted on every Linux host the tests run on. The name
/// gate refuses it, with the line of an unknown type.
#[cfg(target_os = "linux")]
#[test]
fn a_real_volume_of_another_type_is_refused() {
    let proc = std::path::Path::new("/proc/self/status");
    let refusal = super::refuse_ownerless_volume_at(proc).expect_err("procfs");
    assert_eq!(refusal.kind(), io::ErrorKind::Unsupported);
    assert_eq!(refusal.to_string(), super::linux::UNKNOWN_TYPE);
    let file = std::fs::File::open(proc).expect("open");
    let refusal = super::refuse_ownerless_volume_of(&file).expect_err("procfs, open file");
    assert_eq!(refusal.kind(), io::ErrorKind::Unsupported);
    assert_eq!(refusal.to_string(), super::linux::UNKNOWN_TYPE);
}

/// Fail closed on a Linux host: a path with no volume to ask is an error.
#[cfg(target_os = "linux")]
#[test]
fn a_missing_path_is_an_error_on_linux_too() {
    let directory = tempfile::tempdir().expect("tempdir");
    let refusal = super::refuse_ownerless_volume_at(&directory.path().join("missing"))
        .expect_err("nothing to ask");
    assert_eq!(refusal.kind(), io::ErrorKind::NotFound);
}

/// The name, in the temporary directory of the user, of the mount point of the
/// by-hand run (`docs/dev.md`, "Native macOS run").
#[cfg(target_vendor = "apple")]
const BY_HAND_MOUNT_POINT: &str = "pigeon-noowners-volume";

/// The volume without owners of the by-hand run. A test that asks for it fails,
/// and never passes unproven, when nothing is mounted there or when the volume
/// there keeps its owners.
#[cfg(target_vendor = "apple")]
pub(crate) fn mounted_volume_without_owners() -> std::path::PathBuf {
    let mount_point = std::env::temp_dir().join(BY_HAND_MOUNT_POINT);
    let flags = rustix::fs::statfs(&mount_point)
        .expect("mount the disk image first: docs/dev.md, Native macOS run")
        .f_flags;
    assert_ne!(
        flags & MNT_IGNORE_OWNERSHIP,
        0,
        "the volume at the mount point keeps its owners: mount the disk image there"
    );
    mount_point
}

/// On a real volume without owners no owner-only answer is given and nothing
/// owner-only is created, while the bits of the file read 0600 (the control);
/// a wide file is still reported wide, and a file the user names is written.
#[cfg(target_vendor = "apple")]
#[test]
#[ignore = "needs a disk image mounted without owners: docs/dev.md, Native macOS run"]
fn a_real_volume_without_owners_gives_no_owner_only_answer() {
    use std::os::unix::fs::PermissionsExt as _;

    use crate::key_files::{
        create_new_private, file_is_owner_only, is_owner_only, restrict_to_owner, write_user_file,
    };

    let volume = mounted_volume_without_owners();
    let directory = tempfile::tempdir_in(&volume).expect("a directory on the volume");
    let planted = directory.path().join("planted");
    crate::test_files::write(&planted, b"x").expect("write");
    let set_mode = |mode| {
        crate::test_files::set_permissions(&planted, std::fs::Permissions::from_mode(mode))
            .expect("chmod");
    };
    let bits = || {
        std::fs::metadata(&planted)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    };
    let is_unsupported = |refusal: io::Error| refusal.kind() == io::ErrorKind::Unsupported;

    set_mode(0o600);
    assert_eq!(bits(), 0o600, "the bits alone say owner-only");
    assert!(is_unsupported(is_owner_only(&planted).expect_err("path")));
    let open = std::fs::File::open(&planted).expect("open");
    assert!(is_unsupported(
        file_is_owner_only(&open).expect_err("open file")
    ));

    set_mode(0o644);
    assert!(is_unsupported(
        restrict_to_owner(&planted).expect_err("restrict")
    ));
    assert_eq!(bits(), 0o644, "a refused restriction changes no mode");
    assert!(!is_owner_only(&planted).expect("a wide file is reported wide"));
    assert!(!file_is_owner_only(&open).expect("a wide file is reported wide"));

    let database = directory.path().join("profile.db");
    assert!(is_unsupported(
        create_new_private(&database).expect_err("create")
    ));
    assert!(!database.exists(), "the refused create left a file");

    let card = directory.path().join("card");
    write_user_file(&card, b"card").expect("a file the user names is no secret");
    assert_eq!(std::fs::read(&card).expect("read"), b"card");
}

/// A disk image attached for one test, detached again when it is dropped.
#[cfg(target_vendor = "apple")]
struct AttachedImage {
    mount_point: std::path::PathBuf,
}

#[cfg(target_vendor = "apple")]
impl AttachedImage {
    /// Creates an APFS disk image in `directory` and attaches it there with
    /// its owners on, as a user can (`hdiutil attach -owners on`).
    fn with_owners_on(directory: &std::path::Path) -> Self {
        let image = directory.join("image.dmg");
        let mount_point = directory.join("volume");
        crate::test_files::create_dir(&mount_point).expect("mount point");
        let created = crate::test_files::command("/usr/bin/hdiutil")
            .args([
                "create", "-quiet", "-size", "20m", "-fs", "APFS", "-volname",
            ])
            .arg("pigeon-owners-on")
            .arg(&image)
            .status()
            .expect("run hdiutil create");
        assert!(created.success(), "hdiutil create");
        let attached = crate::test_files::command("/usr/bin/hdiutil")
            .args([
                "attach",
                "-quiet",
                "-owners",
                "on",
                "-nobrowse",
                "-mountpoint",
            ])
            .arg(&mount_point)
            .arg(&image)
            .status()
            .expect("run hdiutil attach");
        assert!(attached.success(), "hdiutil attach");
        Self { mount_point }
    }
}

#[cfg(target_vendor = "apple")]
impl Drop for AttachedImage {
    fn drop(&mut self) {
        let _ = crate::test_files::command("/usr/bin/hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(&self.mount_point)
            .status();
    }
}

/// A disk image a user attached with its owners on keeps the owners inside
/// it, and the flags pass (the control), but its bytes are a file another user
/// may read: no owner-only answer is given, no file is read or created, and
/// the directory is refused.
#[cfg(target_vendor = "apple")]
#[test]
#[ignore = "attaches a disk image with hdiutil: docs/dev.md, Native macOS run"]
fn a_disk_image_attached_with_its_owners_on_gives_no_owner_only_answer() {
    use std::os::unix::fs::PermissionsExt as _;

    use crate::key_files::{
        ReadError, check_profile_directory, create_new_private, file_is_owner_only, is_owner_only,
        read_bounded,
    };

    let directory = tempfile::tempdir().expect("tempdir");
    let image = AttachedImage::with_owners_on(directory.path());
    let flags = rustix::fs::statfs(&image.mount_point)
        .expect("statfs")
        .f_flags;
    refuse_ownerless(Ok(flags)).expect("control: the image keeps its owners and is local");

    let profile = image.mount_point.join("profile");
    crate::test_files::create_dir(&profile).expect("profile directory");
    crate::test_files::set_permissions(&profile, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 700");
    let key_file = profile.join("profile.db.rootkey");
    crate::test_files::write(&key_file, b"wrapped key").expect("write");
    crate::test_files::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 600");

    let is_refused = |refusal: &io::Error| {
        refusal.kind() == io::ErrorKind::Unsupported && refusal.to_string() == MOUNTED_BY_A_USER
    };
    assert!(is_refused(&is_owner_only(&key_file).expect_err("by path")));
    let open = std::fs::File::open(&key_file).expect("open");
    assert!(is_refused(
        &file_is_owner_only(&open).expect_err("open file")
    ));
    assert!(matches!(
        read_bounded(&key_file, 4096),
        Err(ReadError::Io(ref refusal)) if is_refused(refusal)
    ));
    let database = profile.join("profile.db");
    assert!(is_refused(
        &check_profile_directory(&database).expect_err("directory")
    ));
    assert!(is_refused(
        &create_new_private(&database).expect_err("create")
    ));
    assert!(!database.exists(), "the refused create left a file");
}
