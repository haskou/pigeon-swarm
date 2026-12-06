// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the Linux judgement of a volume: the parser of the mount table, the
//! two gates and the judgement of the devices on every host (the devices from a
//! table, sysfs and procfs from a tree the test builds); the real reads on a
//! Linux host. The mount table lines are real ones (the build container of
//! `./dev`, a Fedora desktop, a virtual machine with host shares).

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::path::Path;

use super::{
    BlockDevice, DEVICE_NOT_JUDGED, DeviceNumber, Devices, FileSystemWord, IDMAPPED,
    LOCAL_FILE_SYSTEMS, LOOP_MAJOR, MAX_DEPTH, MOUNT_NOT_FOUND, MountEntry, MountKey, STATX_MNT_ID,
    TYPE_MISMATCH, UNKNOWN_TYPE, find_mount, judge_device, judge_mount, mount_key,
    names_external_xfs_device, parse_mount_table, refuse_idmapped, refuse_unless_kept,
    refuse_unless_pair, source_path,
};

const OVERLAY_ROOT: &str = "155 105 0:63 / / rw,relatime - overlay overlay rw,lowerdir=/s/279/fs:/s/278/fs,upperdir=/s/1697/fs,workdir=/s/1697/work,nouserxattr";
const PROC: &str = "157 155 0:72 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw";
const TMPFS: &str =
    "166 155 0:77 / /tmp-tests rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=6291456k";
const EXT4_SCCACHE: &str = "164 155 254:1 /docker/volumes/pigeon-sccache/_data /sccache rw,relatime master:1 - ext4 /dev/vda1 rw,discard,noauto_da_alloc";
const EXT4_TARGET: &str = "165 155 254:1 /docker/volumes/pigeon-target/_data /target rw,relatime master:1 - ext4 /dev/vda1 rw,discard,noauto_da_alloc";
const FAKEOWNER: &str = "167 155 0:45 /hasko/Projects/pigeon-swarm /w rw,nosuid,nodev,relatime - fakeowner /run/host_mark/Users rw,fakeowner";
const NINE_P: &str =
    "98 25 0:52 / /mnt/host rw,relatime - 9p hostshare rw,sync,dirsync,access=client,trans=virtio";
const VIRTIOFS: &str = "40 25 0:38 / /mnt/shared rw,relatime - virtiofs myfs rw";
const SSHFS: &str = "60 25 0:50 / /home/u/remote rw,nosuid,nodev,relatime shared:200 - fuse.sshfs u@host:/ rw,user_id=1000,group_id=1000";
const BTRFS_HOME: &str = "30 1 0:27 /@home /home rw,relatime shared:2 - btrfs /dev/nvme0n1p3 rw,seclabel,compress=zstd:1,ssd,space_cache=v2,subvolid=256,subvol=/@home";
const XFS_OPTIONAL_FIELDS: &str = "31 1 8:2 / /data rw,relatime shared:5 master:3 propagate_from:2 - xfs /dev/sda2 rw,attr2,inode64,logbufs=8,logbsize=32k,noquota";
const ZFS: &str = "35 1 0:40 / /tank rw,noatime shared:9 - zfs tank rw,xattr,posixacl";

fn number(major: u32, minor: u32) -> DeviceNumber {
    DeviceNumber { major, minor }
}

fn is_refusal(error: &io::Error, text: &str) -> bool {
    error.kind() == io::ErrorKind::Unsupported && error.to_string() == text
}

fn only(line: &str) -> MountEntry<'_> {
    let entries = parse_mount_table(line).expect("one line");
    assert_eq!(entries.len(), 1);
    entries[0]
}

/// The lines of the build container and of other hosts parse into the fields
/// the judgement reads, with and without optional fields.
#[test]
fn real_mount_table_lines_parse_into_their_fields() {
    let tmpfs = only(TMPFS);
    assert_eq!(
        tmpfs,
        MountEntry {
            id: 166,
            device: number(0, 77),
            mount_options: "rw,nosuid,nodev,relatime",
            file_system: "tmpfs",
            source: "tmpfs",
            options: "rw,size=6291456k",
        }
    );
    let ext4 = only(EXT4_SCCACHE);
    assert_eq!((ext4.id, ext4.device), (164, number(254, 1)));
    assert_eq!((ext4.file_system, ext4.source), ("ext4", "/dev/vda1"));
    assert_eq!(ext4.options, "rw,discard,noauto_da_alloc");
    let xfs = only(XFS_OPTIONAL_FIELDS);
    assert_eq!(
        (xfs.id, xfs.device, xfs.file_system),
        (31, number(8, 2), "xfs")
    );
    assert_eq!(xfs.source, "/dev/sda2");
    let btrfs = only(BTRFS_HOME);
    assert_eq!((btrfs.device, btrfs.file_system), (number(0, 27), "btrfs"));
    assert_eq!(btrfs.source, "/dev/nvme0n1p3");
    for (line, file_system) in [
        (OVERLAY_ROOT, "overlay"),
        (PROC, "proc"),
        (FAKEOWNER, "fakeowner"),
        (NINE_P, "9p"),
        (VIRTIOFS, "virtiofs"),
        (SSHFS, "fuse.sshfs"),
        (ZFS, "zfs"),
    ] {
        assert_eq!(only(line).file_system, file_system, "{line}");
    }
}

/// A bind mount with an id mapping (`idmapped` in field 6, Linux 5.12 and
/// later) of an ext4 volume passes both gates and is refused for its mapping:
/// the owner it shows is not the owner on the disk.
#[test]
fn an_idmapped_mount_is_refused_before_both_gates() {
    let line = "36 25 8:1 / /home rw,relatime,idmapped shared:1 - ext4 /dev/vda1 rw";
    let entries = parse_mount_table(line).expect("the table");
    let entry = find_mount(&entries, MountKey::Id(36)).expect("found once");
    assert_eq!(entry.mount_options, "rw,relatime,idmapped");
    refuse_unless_pair(entry.file_system, 0xEF53).expect("control: both gates pass");
    let refusal = refuse_unless_kept(&entry, 0xEF53).expect_err("idmapped");
    assert!(is_refusal(&refusal, IDMAPPED), "{refusal}");
    let plain = only(EXT4_SCCACHE);
    refuse_unless_kept(&plain, 0xEF53).expect("no mapping");
    let wrong_magic = refuse_unless_kept(&plain, 0x0102_1994).expect_err("another magic");
    assert!(is_refusal(&wrong_magic, TYPE_MISMATCH));
}

/// Only the option `idmapped` itself is a mapping; a superblock option is not
/// read here, and a longer name is another option.
#[test]
fn only_the_option_idmapped_is_a_mapping() {
    for options in [
        "idmapped",
        "rw,idmapped",
        "idmapped,rw",
        "ro,nosuid,idmapped,relatime",
    ] {
        let refusal = refuse_idmapped(options).expect_err(options);
        assert!(is_refusal(&refusal, IDMAPPED), "{options}");
    }
    for options in [
        "rw",
        "rw,relatime",
        "rw,idmappedx",
        "rw,xidmapped",
        "",
        "idmap",
    ] {
        refuse_idmapped(options).expect(options);
    }
}

/// Two entries of one mount id that disagree on the options of the mount (one
/// of them idmapped) are no answer.
#[test]
fn entries_that_disagree_on_the_mount_options_are_refused() {
    let table = "36 25 8:1 / /home rw,relatime shared:1 - ext4 /dev/vda1 rw\n\
                 36 25 8:1 / /home rw,relatime,idmapped shared:1 - ext4 /dev/vda1 rw\n";
    let entries = parse_mount_table(table).expect("the table");
    let refusal = find_mount(&entries, MountKey::Id(36)).expect_err("disagree");
    assert!(is_refusal(&refusal, MOUNT_NOT_FOUND));
}

/// A whole table parses line by line; the trailing newline is no line.
#[test]
fn a_table_parses_every_line() {
    let table = format!("{OVERLAY_ROOT}\n{PROC}\n{TMPFS}\n{EXT4_SCCACHE}\n");
    let ids: Vec<u64> = parse_mount_table(&table)
        .expect("the table")
        .iter()
        .map(|entry| entry.id)
        .collect();
    assert_eq!(ids, [155, 157, 166, 164]);
    assert_eq!(
        parse_mount_table("").expect("empty"),
        Vec::<MountEntry<'_>>::new()
    );
}

/// Fail closed: one line of another shape refuses the whole table.
#[test]
fn a_malformed_line_refuses_the_table() {
    for line in [
        "",
        "garbage",
        "166 155 0:77 / /tmp-tests rw tmpfs tmpfs rw",
        "166 155 0:77 / - tmpfs tmpfs rw",
        "166 155 0:77 / /tmp-tests rw - tmpfs tmpfs",
        "166 155 0:77 / /tmp-tests rw - tmpfs tmpfs rw extra",
        "166 155 0:77 / /tmp-tests rw -  tmpfs rw",
        "x 155 0:77 / /tmp-tests rw - tmpfs tmpfs rw",
        "+166 155 0:77 / /tmp-tests rw - tmpfs tmpfs rw",
        "-1 155 0:77 / /tmp-tests rw - tmpfs tmpfs rw",
        "166 155 0-77 / /tmp-tests rw - tmpfs tmpfs rw",
        "166 155 0: / /tmp-tests rw - tmpfs tmpfs rw",
        "166 155 :77 / /tmp-tests rw - tmpfs tmpfs rw",
        "166 155 +0:77 / /tmp-tests rw - tmpfs tmpfs rw",
        "166 155 0:77:1 / /tmp-tests rw - tmpfs tmpfs rw",
        "166 155 0:4294967296 / /tmp-tests rw - tmpfs tmpfs rw",
    ] {
        let table = format!("{TMPFS}\n{line}\n{PROC}\n");
        let refusal = parse_mount_table(&table).expect_err(line);
        assert!(is_refusal(&refusal, MOUNT_NOT_FOUND), "{line}: {refusal}");
    }
}

/// An empty source is a source (the kernel prints one for some mounts): only
/// btrfs and bcachefs read it, and there it is refused as no device path.
#[test]
fn an_empty_source_is_parsed_and_never_a_device_path() {
    let entry = only("166 155 0:77 / /tmp-tests rw - tmpfs  rw");
    assert_eq!(
        (entry.file_system, entry.source, entry.options),
        ("tmpfs", "", "rw")
    );
    let refusal = source_path(entry.source).expect_err("no device path");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
}

/// The separator is the first `-` from field 7 on, so an optional field is
/// never taken as the type.
#[test]
fn the_separator_is_searched_from_the_seventh_field() {
    let entry = only("31 1 8:2 / /data rw shared:5 - xfs /dev/sda2 rw");
    assert_eq!((entry.file_system, entry.source), ("xfs", "/dev/sda2"));
    let entry = only("31 1 8:2 - /data rw - xfs /dev/sda2 rw");
    assert_eq!(entry.file_system, "xfs");
}

/// The device number is two decimal numbers of digits only.
#[test]
fn a_device_number_is_two_decimal_numbers() {
    assert_eq!(DeviceNumber::parse("254:1"), Some(number(254, 1)));
    assert_eq!(DeviceNumber::parse("0:77"), Some(number(0, 77)));
    for text in [
        "",
        ":",
        "254:",
        ":1",
        "254-1",
        "254:1\n",
        " 254:1",
        "254:+1",
        "a:1",
        "4294967296:0",
    ] {
        assert_eq!(DeviceNumber::parse(text), None, "{text:?}");
    }
}

/// `statx` with `STATX_MNT_ID` in its mask is found by the mount id; without
/// it (a kernel before 5.8) by the device number.
#[test]
fn the_mount_is_keyed_by_its_id_when_statx_gave_one() {
    assert_eq!(STATX_MNT_ID, 0x1000);
    let device = number(254, 1);
    assert_eq!(mount_key(STATX_MNT_ID, 164, device), MountKey::Id(164));
    assert_eq!(
        mount_key(0x0fff | STATX_MNT_ID, 164, device),
        MountKey::Id(164)
    );
    assert_eq!(mount_key(0, 164, device), MountKey::Device(device));
    assert_eq!(
        mount_key(!STATX_MNT_ID, 164, device),
        MountKey::Device(device)
    );
}

/// The entry is found by its id, and by its device on an old kernel, where the
/// bind mounts of one volume agree.
#[test]
fn the_entry_is_found_by_its_id_or_its_device() {
    let table = format!("{OVERLAY_ROOT}\n{TMPFS}\n{EXT4_SCCACHE}\n{EXT4_TARGET}\n");
    let entries = parse_mount_table(&table).expect("the table");
    assert_eq!(
        find_mount(&entries, MountKey::Id(166))
            .expect("tmpfs")
            .file_system,
        "tmpfs"
    );
    assert_eq!(
        find_mount(&entries, MountKey::Id(165)).expect("ext4").id,
        165
    );
    let by_device = find_mount(&entries, MountKey::Device(number(254, 1))).expect("ext4");
    assert_eq!((by_device.id, by_device.file_system), (164, "ext4"));
}

/// Fail closed: no entry, or entries that disagree, is a refusal.
#[test]
fn a_missing_or_ambiguous_entry_is_refused() {
    let table = format!("{TMPFS}\n{EXT4_SCCACHE}\n");
    let entries = parse_mount_table(&table).expect("the table");
    let refusal = find_mount(&entries, MountKey::Id(999)).expect_err("no entry");
    assert!(is_refusal(&refusal, MOUNT_NOT_FOUND));
    let refusal = find_mount(&entries, MountKey::Device(number(0, 1))).expect_err("no entry");
    assert!(is_refusal(&refusal, MOUNT_NOT_FOUND));

    for twin in [
        "166 155 0:77 / /x rw - 9p tmpfs rw,size=6291456k",
        "166 155 0:78 / /x rw - tmpfs tmpfs rw,size=6291456k",
        "166 155 0:77 / /x rw - tmpfs other rw,size=6291456k",
        "166 155 0:77 / /x rw - tmpfs tmpfs rw,size=1k",
    ] {
        let table = format!("{TMPFS}\n{twin}\n");
        let entries = parse_mount_table(&table).expect("the table");
        let refusal = find_mount(&entries, MountKey::Id(166)).expect_err(twin);
        assert!(is_refusal(&refusal, MOUNT_NOT_FOUND), "{twin}");
    }
    let same = format!("{TMPFS}\n166 155 0:77 / /elsewhere ro - tmpfs tmpfs rw,size=6291456k\n");
    let entries = parse_mount_table(&same).expect("the table");
    find_mount(&entries, MountKey::Id(166)).expect("two lines that agree");

    let by_device = format!("{EXT4_SCCACHE}\n170 155 254:1 / /x rw - xfs /dev/vda1 rw\n");
    let entries = parse_mount_table(&by_device).expect("the table");
    let refusal = find_mount(&entries, MountKey::Device(number(254, 1))).expect_err("two types");
    assert!(is_refusal(&refusal, MOUNT_NOT_FOUND));
}

/// The pairs are the ones of the Linux `include/uapi/linux/magic.h`.
#[test]
fn the_pairs_are_the_ones_of_the_linux_magic_header() {
    assert_eq!(
        LOCAL_FILE_SYSTEMS,
        [
            ("ext2", 0xEF53),
            ("ext3", 0xEF53),
            ("ext4", 0xEF53),
            ("xfs", 0x5846_5342),
            ("btrfs", 0x9123_683E),
            ("bcachefs", 0xCA45_1A4E),
            ("tmpfs", 0x0102_1994),
        ]
    );
    for (name, magic) in LOCAL_FILE_SYSTEMS {
        refuse_unless_pair(name, magic).expect(name);
    }
}

/// The name gate: a type not on the list is refused whatever magic it shows,
/// the magic of a local type included (9p passes the host's `f_type`).
#[test]
fn a_type_not_on_the_list_is_refused_whatever_its_magic() {
    for name in [
        "9p",
        "virtiofs",
        "fuse",
        "fuse.sshfs",
        "fakeowner",
        "overlay",
        "zfs",
        "f2fs",
        "nfs",
        "nfs4",
        "cifs",
        "smb3",
        "proc",
        "vfat",
        "exfat",
        "ecryptfs",
        "EXT4",
        "ext4 ",
        "",
    ] {
        for magic in [
            0xEF53,
            0x0102_1994,
            0x794C_7630,
            0x2FC1_2FC1,
            0xF2F5_2010,
            0x0102_1997,
        ] {
            let refusal = refuse_unless_pair(name, magic).expect_err(name);
            assert!(is_refusal(&refusal, UNKNOWN_TYPE), "{name} {magic:#x}");
        }
    }
}

/// The magic gate: a type on the list with another magic is refused, a
/// sign-extended word and a magic in the high half included.
#[test]
fn a_listed_type_with_another_magic_is_refused() {
    for (name, magic) in [
        ("ext4", 0x0102_1994),
        ("tmpfs", 0xEF53),
        ("btrfs", 0xFFFF_FFFF_9123_683E),
        ("bcachefs", 0xFFFF_FFFF_CA45_1A4E),
        ("ext4", 0x0000_EF53_0000_0000),
        ("ext4", 0x1_0000_EF53),
        ("xfs", 0),
        ("xfs", u64::MAX),
    ] {
        let refusal = refuse_unless_pair(name, magic).expect_err(name);
        assert!(is_refusal(&refusal, TYPE_MISMATCH), "{name} {magic:#x}");
    }
}

/// The word of `f_type` is read as its bits at its own width: the btrfs magic
/// in an `i32` (negative) is the btrfs magic, not a sign-extended number.
#[test]
fn the_type_word_is_zero_extended_at_its_width() {
    let btrfs_32 = 0x9123_683E_u32.cast_signed();
    assert!(btrfs_32 < 0);
    assert_eq!(btrfs_32.bits(), 0x9123_683E);
    refuse_unless_pair("btrfs", btrfs_32.bits()).expect("a 32-bit target");
    assert_eq!((-1_i32).bits(), 0xFFFF_FFFF);
    assert_eq!(0x9123_683E_i64.bits(), 0x9123_683E);
    refuse_unless_pair("btrfs", 0x9123_683E_i64.bits()).expect("a 64-bit target");
    assert_eq!((-1_i64).bits(), u64::MAX);
    assert_eq!(0xCA45_1A4E_u32.bits(), 0xCA45_1A4E);
    assert_eq!(u32::MAX.bits(), 0xFFFF_FFFF);
    let sign_extended = i64::from(btrfs_32);
    let refusal = refuse_unless_pair("btrfs", sign_extended.bits()).expect_err("sign-extended");
    assert!(is_refusal(&refusal, TYPE_MISMATCH));
}

#[test]
fn the_refusals_are_fixed_lines() {
    assert_eq!(
        UNKNOWN_TYPE,
        "the volume is not a local file system known to keep owners (a network share, a \
         user-space or virtual machine share, or an unknown type), so no file on it is proven \
         owner-only"
    );
    assert_eq!(
        TYPE_MISMATCH,
        "the volume reports another file system type than the mount table names, so no file on \
         it is proven owner-only"
    );
    assert_eq!(
        MOUNT_NOT_FOUND,
        "the mount of the volume is not found once and unchanged in the mount table, so no file \
         on it is proven owner-only"
    );
    assert_eq!(
        DEVICE_NOT_JUDGED,
        "a device under the volume (a loop device, a member device, an external journal or log) \
         is not proven local, so no file on it is proven owner-only"
    );
    assert_eq!(
        super::PATH_CHANGED,
        "the path named another file while its volume was judged"
    );
}

/// A source is taken as a device path only when it is absolute and has no
/// escape.
#[test]
fn a_source_is_a_device_path_only_when_absolute_and_plain() {
    assert_eq!(
        source_path("/dev/vda1").expect("a path"),
        Path::new("/dev/vda1")
    );
    for source in ["tmpfs", "dev/vda1", "", "/dev/my\\040disk", "UUID=1234"] {
        let refusal = source_path(source).expect_err(source);
        assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED), "{source}");
    }
}

#[test]
fn an_external_xfs_log_or_realtime_device_is_seen_in_the_options() {
    assert!(names_external_xfs_device("rw,logdev=/dev/sdb1,noquota"));
    assert!(names_external_xfs_device("rtdev=/dev/sdc"));
    assert!(!names_external_xfs_device(
        "rw,attr2,inode64,logbufs=8,logbsize=32k,noquota"
    ));
    assert!(!names_external_xfs_device("rw,nologdev=1"));
}

/// The devices of a test: block devices, btrfs file systems, journals and
/// sources from tables.
#[derive(Default)]
struct Table {
    blocks: HashMap<(u32, u32), BlockDevice>,
    btrfs: Vec<Vec<DeviceNumber>>,
    journals: Vec<&'static str>,
    sources: HashMap<&'static str, DeviceNumber>,
    asked: RefCell<Vec<DeviceNumber>>,
}

impl Table {
    fn block(
        mut self,
        device: DeviceNumber,
        name: &str,
        is_loop: bool,
        lower: &[DeviceNumber],
    ) -> Self {
        self.blocks.insert(
            (device.major, device.minor),
            BlockDevice {
                name: name.to_owned(),
                is_loop,
                lower: lower.to_vec(),
            },
        );
        self
    }
}

impl Devices for Table {
    fn block_device(&self, device: DeviceNumber) -> io::Result<BlockDevice> {
        self.asked.borrow_mut().push(device);
        self.blocks
            .get(&(device.major, device.minor))
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn btrfs_members(&self, member: DeviceNumber) -> io::Result<Vec<DeviceNumber>> {
        self.btrfs
            .iter()
            .find(|members| members.contains(&member))
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn has_internal_journal(&self, device_name: &str) -> io::Result<bool> {
        Ok(self.journals.contains(&device_name))
    }

    fn device_at(&self, path: &Path) -> io::Result<DeviceNumber> {
        self.sources
            .get(path.to_str().expect("utf-8"))
            .copied()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }
}

const VDA: DeviceNumber = DeviceNumber {
    major: 254,
    minor: 0,
};
const VDA1: DeviceNumber = DeviceNumber {
    major: 254,
    minor: 1,
};
const LOOP0: DeviceNumber = DeviceNumber {
    major: LOOP_MAJOR,
    minor: 0,
};
const LOOP1: DeviceNumber = DeviceNumber {
    major: LOOP_MAJOR,
    minor: 1,
};
const LOOP0P1: DeviceNumber = DeviceNumber {
    major: 259,
    minor: 0,
};
const DM0: DeviceNumber = DeviceNumber {
    major: 253,
    minor: 0,
};
const NVME_P3: DeviceNumber = DeviceNumber {
    major: 259,
    minor: 3,
};

/// A disk with one partition, as the build container has it.
fn disk() -> Table {
    Table::default()
        .block(VDA, "vda", false, &[])
        .block(VDA1, "vda1", false, &[VDA])
}

fn entry<'t>(
    file_system: &'t str,
    device: DeviceNumber,
    source: &'t str,
    options: &'t str,
) -> MountEntry<'t> {
    MountEntry {
        id: 1,
        device,
        mount_options: "rw,relatime",
        file_system,
        source,
        options,
    }
}

/// tmpfs keeps its bytes in memory: no device is asked.
#[test]
fn tmpfs_has_no_device_to_judge() {
    let table = Table::default();
    judge_mount(&entry("tmpfs", number(0, 77), "tmpfs", "rw"), &table, 0).expect("tmpfs");
    assert_eq!(*table.asked.borrow(), Vec::<DeviceNumber>::new());
}

/// ext4 on a partition of a disk with its journal inside passes, and the disk
/// below the partition is asked too.
#[test]
fn ext4_on_a_disk_partition_with_an_internal_journal_passes() {
    let mut table = disk();
    table.journals = vec!["vda1"];
    judge_mount(&entry("ext4", VDA1, "/dev/vda1", "rw"), &table, 0).expect("ext4");
    assert!(table.asked.borrow().contains(&VDA));
    judge_mount(&entry("ext3", VDA1, "/dev/vda1", "rw"), &table, 0).expect("ext3");
    judge_mount(&entry("ext2", VDA1, "/dev/vda1", "rw"), &table, 0).expect("ext2");
}

/// Fail closed: an ext3/ext4 whose journal is not inside it (an external
/// journal device, or none) is refused, and so is one on an anonymous device.
#[test]
fn ext4_without_an_internal_journal_or_device_is_refused() {
    let mut table = disk();
    table.journals = vec!["vda", "sdb1"];
    for file_system in ["ext3", "ext4"] {
        let refusal = judge_mount(&entry(file_system, VDA1, "/dev/vda1", "rw"), &table, 0)
            .expect_err(file_system);
        assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED), "{file_system}");
    }
    table.journals = vec!["vda1"];
    for file_system in ["ext2", "ext3", "ext4", "xfs"] {
        let refusal = judge_mount(
            &entry(file_system, number(0, 30), "/dev/vda1", "rw"),
            &table,
            0,
        )
        .expect_err(file_system);
        assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED), "{file_system}");
    }
}

/// A loop device under the volume is refused whatever its backing file: the
/// file sysfs names is not proven to be the one the device reads, and it may
/// sit on a share or be readable by every local user. The device is refused by
/// its major number before sysfs is asked, for ext4 and for xfs alike.
#[test]
fn a_loop_device_is_refused_whatever_its_backing_file() {
    let mut table = Table::default().block(LOOP0, "loop0", true, &[]);
    table.journals = vec!["loop0"];
    for file_system in ["ext4", "xfs", "ext2"] {
        let refusal = judge_mount(&entry(file_system, LOOP0, "/dev/loop0", "rw"), &table, 0)
            .expect_err(file_system);
        assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED), "{file_system}");
    }
    let empty = Table::default();
    let refusal = judge_device(LOOP0, &empty, 0).expect_err("refused before sysfs");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
    assert_eq!(*empty.asked.borrow(), Vec::<DeviceNumber>::new());
}

/// Fail closed: a loop device with no file bound (no `loop` in sysfs) is
/// refused by its major number too.
#[test]
fn a_loop_device_without_a_backing_file_is_refused() {
    let table = Table::default().block(LOOP1, "loop1", false, &[]);
    let refusal = judge_device(LOOP1, &table, 0).expect_err("no backing file");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
}

/// A device sysfs shows bound to a file is a loop device whatever its major
/// number: refused, while the same device without the mark passes (the control).
#[test]
fn a_device_sysfs_shows_as_a_loop_is_refused_whatever_its_major() {
    let other = number(259, 9);
    let marked = Table::default().block(other, "loop9", true, &[]);
    let refusal = judge_device(other, &marked, 0).expect_err("a loop by sysfs");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
    let plain = Table::default().block(other, "nvme1n1", false, &[]);
    judge_device(other, &plain, 0).expect("control: no loop mark");
}

/// A partition of a loop device and a stacked device over a loop device lead
/// to the loop device, which is refused; the same stack over a disk passes.
#[test]
fn a_partition_or_a_stacked_device_over_a_loop_is_refused() {
    let table = Table::default()
        .block(LOOP0, "loop0", true, &[])
        .block(LOOP0P1, "loop0p1", false, &[LOOP0])
        .block(DM0, "dm-0", false, &[LOOP0]);
    for device in [LOOP0P1, DM0] {
        let refusal = judge_device(device, &table, 0).expect_err("over a loop");
        assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
    }
    let over_a_disk = disk().block(DM0, "dm-0", false, &[VDA1]);
    judge_device(DM0, &over_a_disk, 0).expect("control: over a disk partition");
}

/// A device that sysfs does not show stays its error.
#[test]
fn a_device_sysfs_does_not_show_is_an_error() {
    let table = disk();
    let refusal = judge_device(number(8, 0), &table, 0).expect_err("no such device");
    assert_eq!(refusal.kind(), io::ErrorKind::NotFound);
    let refusal = judge_mount(&entry("xfs", number(8, 0), "/dev/sda", "rw"), &table, 0)
        .expect_err("no such device");
    assert_eq!(refusal.kind(), io::ErrorKind::NotFound);
}

/// xfs with its log and realtime data on its own device passes; one with an
/// external log or realtime device is refused.
#[test]
fn xfs_with_an_external_device_is_refused() {
    let table = disk();
    judge_mount(
        &entry("xfs", VDA1, "/dev/vda1", "rw,attr2,inode64,noquota"),
        &table,
        0,
    )
    .expect("xfs");
    for options in ["rw,logdev=/dev/sdb1", "rw,rtdev=/dev/sdc1"] {
        let refusal =
            judge_mount(&entry("xfs", VDA1, "/dev/vda1", options), &table, 0).expect_err(options);
        assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED), "{options}");
    }
}

/// btrfs: every member of the file system of the source device is judged, and
/// a loop member refuses the volume.
#[test]
fn every_btrfs_member_is_judged() {
    let mut table = disk()
        .block(NVME_P3, "nvme0n1p3", false, &[])
        .block(LOOP0, "loop0", true, &[]);
    table.sources.insert("/dev/nvme0n1p3", NVME_P3);
    table.btrfs = vec![vec![NVME_P3, VDA1]];
    judge_mount(
        &entry("btrfs", number(0, 27), "/dev/nvme0n1p3", "rw"),
        &table,
        0,
    )
    .expect("local members");
    assert_eq!(*table.asked.borrow(), [NVME_P3, VDA1, VDA]);

    table.btrfs = vec![vec![VDA1], vec![NVME_P3, LOOP0]];
    let refusal = judge_mount(
        &entry("btrfs", number(0, 27), "/dev/nvme0n1p3", "rw"),
        &table,
        0,
    )
    .expect_err("a loop member");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));

    let refusal = judge_mount(&entry("btrfs", number(0, 27), "nvme", "rw"), &table, 0)
        .expect_err("not a path");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
    let refusal = judge_mount(&entry("btrfs", number(0, 27), "/dev/sdz", "rw"), &table, 0)
        .expect_err("no device");
    assert_eq!(refusal.kind(), io::ErrorKind::NotFound);
}

/// bcachefs: every member the source names is judged, and a loop member
/// refuses the volume.
#[test]
fn every_bcachefs_member_is_judged() {
    let mut table = disk()
        .block(NVME_P3, "nvme0n1p3", false, &[])
        .block(LOOP0, "loop0", true, &[]);
    table.sources.insert("/dev/vda1", VDA1);
    table.sources.insert("/dev/nvme0n1p3", NVME_P3);
    table.sources.insert("/dev/loop0", LOOP0);
    judge_mount(
        &entry("bcachefs", number(0, 40), "/dev/vda1:/dev/nvme0n1p3", "rw"),
        &table,
        0,
    )
    .expect("local members");
    assert_eq!(*table.asked.borrow(), [VDA1, VDA, NVME_P3]);
    let refusal = judge_mount(
        &entry("bcachefs", number(0, 40), "/dev/vda1:/dev/loop0", "rw"),
        &table,
        0,
    )
    .expect_err("a loop member");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
    let refusal = judge_mount(
        &entry("bcachefs", number(0, 40), "/dev/vda1:sdb", "rw"),
        &table,
        0,
    )
    .expect_err("not a path");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
}

/// A type off the list has no devices to judge: it is refused.
#[test]
fn a_type_off_the_list_is_refused_by_the_device_judgement_too() {
    let table = disk();
    for file_system in ["overlay", "zfs", "f2fs", "9p", "nfs"] {
        let refusal = judge_mount(&entry(file_system, VDA1, "/dev/vda1", "rw"), &table, 0)
            .expect_err(file_system);
        assert!(is_refusal(&refusal, UNKNOWN_TYPE), "{file_system}");
    }
}

/// A chain of `count` devices: stacked devices, each over the next one, down
/// to a disk; the first device is `253:0`.
fn stacked_chain(count: u32) -> Table {
    let disk = number(254, 100);
    let mut table = Table::default().block(disk, "vdb", false, &[]);
    for index in 0..count - 1 {
        let next = if index + 2 == count {
            disk
        } else {
            number(253, index + 1)
        };
        table = table.block(number(253, index), &format!("dm-{index}"), false, &[next]);
    }
    table
}

/// At most [`MAX_DEPTH`] levels are followed: a chain that reaches it is
/// refused, one level less passes.
#[test]
fn a_stack_deeper_than_the_bound_is_refused() {
    assert_eq!(MAX_DEPTH, 8);
    let levels = u32::try_from(MAX_DEPTH).expect("small");
    let shallow = stacked_chain(levels);
    judge_device(number(253, 0), &shallow, 0).expect("eight levels");
    assert_eq!(shallow.asked.borrow().len(), MAX_DEPTH);
    let deep = stacked_chain(levels + 1);
    let refusal = judge_device(number(253, 0), &deep, 0).expect_err("nine levels");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));

    let disk = disk();
    judge_device(VDA, &disk, MAX_DEPTH - 1).expect("the last level");
    let refusal = judge_device(VDA, &disk, MAX_DEPTH).expect_err("past the bound");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
    let refusal = judge_device(VDA1, &disk, MAX_DEPTH - 1).expect_err("its disk is past the bound");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
}

/// A stack of devices that never ends (a cycle sysfs would never show) is
/// refused at the bound, not followed forever.
#[test]
fn a_cycle_of_devices_is_refused_at_the_bound() {
    let table = Table::default()
        .block(DM0, "dm-0", false, &[number(253, 1)])
        .block(number(253, 1), "dm-1", false, &[DM0]);
    let refusal = judge_device(DM0, &table, 0).expect_err("a cycle");
    assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
    assert_eq!(table.asked.borrow().len(), MAX_DEPTH);
}

/// The readers of sysfs and procfs, on a tree the test builds with the layout
/// of the build container: a partition directory has `partition` and lies in
/// the directory of its disk, a disk has `slaves`, a loop device with a file
/// has a `loop` directory, a detached one has none.
#[cfg(unix)]
mod trees {
    use std::io;
    use std::path::{Path, PathBuf};

    use super::super::{
        BlockDevice, read_block_device, read_btrfs_members, read_has_internal_journal,
    };
    use super::{DM0, LOOP0, LOOP1, NVME_P3, VDA, VDA1, number};
    use crate::test_files::{create_dir_all, symlink, write};

    /// Plants the directory of one block device under `devices` and its link
    /// in `dev/block`.
    fn device(sys: &Path, relative: &str, dev: &str, files: &[(&str, &str)]) -> PathBuf {
        let directory = sys.join("devices").join(relative);
        create_dir_all(&directory).expect("mkdir");
        write(directory.join("dev"), format!("{dev}\n")).expect("dev");
        for (name, contents) in files {
            let path = directory.join(name);
            create_dir_all(path.parent().expect("parent")).expect("mkdir");
            write(&path, contents).expect("write");
        }
        create_dir_all(sys.join("dev/block")).expect("mkdir");
        symlink(&directory, sys.join("dev/block").join(dev)).expect("link");
        directory
    }

    /// The tree of the tests: a virtio disk with a partition, two loop devices
    /// (one with a file, one detached), a device mapper device over the first.
    pub(super) fn sysfs() -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("tempdir");
        let sys = root.path();
        device(sys, "pci/virtio2/block/vda", "254:0", &[]);
        create_dir_all(sys.join("devices/pci/virtio2/block/vda/slaves")).expect("mkdir");
        device(
            sys,
            "pci/virtio2/block/vda/vda1",
            "254:1",
            &[("partition", "1\n")],
        );
        let loop0 = device(
            sys,
            "virtual/block/loop0",
            "7:0",
            &[("loop/backing_file", "/share/disk.img\n")],
        );
        create_dir_all(loop0.join("slaves")).expect("mkdir");
        device(sys, "virtual/block/loop1", "7:1", &[]);
        let dm0 = device(sys, "virtual/block/dm-0", "253:0", &[]);
        create_dir_all(dm0.join("slaves")).expect("mkdir");
        symlink(&loop0, dm0.join("slaves/loop0")).expect("slave");
        device(
            sys,
            "pci/nvme/nvme0n1/nvme0n1p3",
            "259:3",
            &[("partition", "3\n")],
        );
        write(sys.join("devices/pci/nvme/nvme0n1/dev"), "259:0\n").expect("disk");
        root
    }

    #[test]
    fn a_partition_has_its_disk_below_it() {
        let sys = sysfs();
        assert_eq!(
            read_block_device(sys.path(), VDA1).expect("vda1"),
            BlockDevice {
                name: "vda1".to_owned(),
                is_loop: false,
                lower: vec![VDA],
            }
        );
        let disk = read_block_device(sys.path(), VDA).expect("vda");
        assert_eq!(
            (disk.name.as_str(), disk.is_loop, disk.lower),
            ("vda", false, vec![])
        );
    }

    #[test]
    fn a_loop_device_bound_to_a_file_shows_its_loop_directory() {
        let sys = sysfs();
        assert_eq!(
            read_block_device(sys.path(), LOOP0).expect("loop0"),
            BlockDevice {
                name: "loop0".to_owned(),
                is_loop: true,
                lower: vec![],
            }
        );
        let detached = read_block_device(sys.path(), LOOP1).expect("loop1");
        assert_eq!((detached.name.as_str(), detached.is_loop), ("loop1", false));
    }

    #[test]
    fn a_stacked_device_has_its_slaves_below_it() {
        let sys = sysfs();
        let dm = read_block_device(sys.path(), DM0).expect("dm-0");
        assert_eq!((dm.name.as_str(), dm.lower), ("dm-0", vec![LOOP0]));
        let partition = read_block_device(sys.path(), NVME_P3).expect("nvme0n1p3");
        assert_eq!(partition.lower, vec![number(259, 0)]);
    }

    /// The text of `loop/backing_file` is not read: a loop device is a loop
    /// device whatever it names (a deleted file, a relative path, nothing).
    #[test]
    fn the_backing_file_text_of_a_loop_device_is_not_read() {
        let sys = sysfs();
        let backing = sys
            .path()
            .join("devices/virtual/block/loop0/loop/backing_file");
        for contents in ["/share/disk.img (deleted)\n", "share/disk.img\n", "\n", ""] {
            write(&backing, contents).expect("write");
            let device = read_block_device(sys.path(), LOOP0).expect(contents);
            assert!(device.is_loop, "{contents:?}");
        }
    }

    /// Fail closed: a device sysfs does not show and a device number of another
    /// shape are errors.
    #[test]
    fn what_sysfs_does_not_show_plainly_is_an_error() {
        let sys = sysfs();
        let missing = read_block_device(sys.path(), number(8, 0)).expect_err("no entry");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);

        write(
            sys.path().join("devices/pci/virtio2/block/vda/dev"),
            "254-0\n",
        )
        .expect("write");
        let refusal = read_block_device(sys.path(), VDA1).expect_err("a bad disk number");
        assert_eq!(refusal.kind(), io::ErrorKind::InvalidData);
    }

    /// The btrfs members are listed by `fs/btrfs/<uuid>/devices`; a directory
    /// without `devices` (`features`) is skipped.
    #[test]
    fn the_btrfs_members_are_the_devices_of_its_file_system() {
        let sys = sysfs();
        create_dir_all(sys.path().join("fs/btrfs/features")).expect("mkdir");
        let devices = sys.path().join("fs/btrfs/0b1f-uuid/devices");
        create_dir_all(&devices).expect("mkdir");
        symlink(
            sys.path().join("devices/pci/nvme/nvme0n1/nvme0n1p3"),
            devices.join("nvme0n1p3"),
        )
        .expect("member");
        symlink(
            sys.path().join("devices/virtual/block/loop0"),
            devices.join("loop0"),
        )
        .expect("member");

        let mut members = read_btrfs_members(sys.path(), NVME_P3).expect("members");
        members.sort_by_key(|member| (member.major, member.minor));
        assert_eq!(members, vec![LOOP0, NVME_P3]);
        let refusal = read_btrfs_members(sys.path(), VDA1).expect_err("not a member");
        assert_eq!(refusal.kind(), io::ErrorKind::NotFound);
        let empty = tempfile::tempdir().expect("tempdir");
        let refusal = read_btrfs_members(empty.path(), NVME_P3).expect_err("no btrfs");
        assert_eq!(refusal.kind(), io::ErrorKind::NotFound);
    }

    /// An internal journal is listed as `<device>-<inode>`; an external one by
    /// the name of its own device.
    #[test]
    fn an_internal_journal_is_listed_with_its_inode() {
        let proc = tempfile::tempdir().expect("tempdir");
        let empty = read_has_internal_journal(proc.path(), "vda1").expect("no fs/jbd2");
        assert!(!empty);
        for journal in ["vda1-8", "dm-0-8", "sdb1", "nvme0n1p2-x"] {
            create_dir_all(proc.path().join("fs/jbd2").join(journal)).expect("mkdir");
        }
        for (device, internal) in [
            ("vda1", true),
            ("dm-0", true),
            ("vda", false),
            ("dm", false),
            ("sdb1", false),
            ("nvme0n1p2", false),
            ("sdc", false),
        ] {
            assert_eq!(
                read_has_internal_journal(proc.path(), device).expect("read"),
                internal,
                "{device}"
            );
        }
    }
}

/// The real reads on a Linux host: `statx`, `statfs` and the mount table of
/// this process, with procfs and sysfs replaced by a tree where the test needs
/// to name the type itself. The temporary directory must be on a tmpfs (the
/// test runs of `./dev` set `TMPDIR=/tmp-tests`).
#[cfg(target_os = "linux")]
mod host {
    use std::io;
    use std::os::fd::AsFd as _;
    use std::path::Path;

    use super::super::{
        DEVICE_NOT_JUDGED, Devices as _, FileSystemWord as _, Host, LOOP_MAJOR, MOUNT_NOT_FOUND,
        MOUNT_TABLE_MAX_LEN, STATX_MNT_ID, TYPE_MISMATCH, UNKNOWN_TYPE, host, judge_device,
    };
    use super::{LOOP0, VDA1, is_refusal, number};
    use crate::test_files::{create_dir_all, write};

    /// A file in a temporary directory on a tmpfs, and its mount id.
    fn tmpfs_file() -> (tempfile::TempDir, std::path::PathBuf, u64) {
        use rustix::fs::{AtFlags, CWD, StatxFlags, statfs, statx};
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("file");
        write(&path, b"x").expect("write");
        assert_eq!(
            statfs(&path).expect("statfs").f_type.bits(),
            0x0102_1994,
            "run with TMPDIR on a tmpfs (./dev sets /tmp-tests)"
        );
        let status = statx(CWD, &path, AtFlags::empty(), StatxFlags::MNT_ID).expect("statx");
        assert_ne!(
            status.stx_mask & STATX_MNT_ID,
            0,
            "a kernel with STATX_MNT_ID"
        );
        (directory, path, status.stx_mnt_id)
    }

    /// A procfs whose mount table is `table`.
    fn procfs(table: &str) -> tempfile::TempDir {
        let proc = tempfile::tempdir().expect("tempdir");
        create_dir_all(proc.path().join("self")).expect("mkdir");
        write(proc.path().join("self/mountinfo"), table).expect("write");
        proc
    }

    #[test]
    fn the_statx_flag_is_the_one_of_rustix() {
        assert_eq!(STATX_MNT_ID, rustix::fs::StatxFlags::MNT_ID.bits());
    }

    /// The real reads: a file on a tmpfs passes by path and on the open file,
    /// through the real mount table.
    #[test]
    fn a_file_on_a_tmpfs_passes() {
        let (directory, path, _) = tmpfs_file();
        let file = std::fs::File::open(&path).expect("open");
        host().judge_path(&path, 0).expect("by path");
        host()
            .judge_path(directory.path(), 0)
            .expect("the directory");
        host().judge_file(file.as_fd(), 0).expect("the open file");
    }

    /// The name gate on a real file: the mount table names the type, whatever
    /// magic the volume reports. A tmpfs named 9p, virtiofs or overlay in the
    /// mount table is refused; named ext4 it fails the magic gate; named tmpfs
    /// it passes. The mount is found by its real mount id.
    #[test]
    fn the_mount_table_decides_the_name_of_a_real_file() {
        let (_directory, path, id) = tmpfs_file();
        let file = std::fs::File::open(&path).expect("open");
        let sys = tempfile::tempdir().expect("tempdir");
        let line = |file_system: &str| format!("{id} 1 0:99 / /x rw - {file_system} none rw\n");
        for (file_system, text) in [
            ("9p", UNKNOWN_TYPE),
            ("virtiofs", UNKNOWN_TYPE),
            ("overlay", UNKNOWN_TYPE),
            ("fakeowner", UNKNOWN_TYPE),
            ("ext4", TYPE_MISMATCH),
            ("btrfs", TYPE_MISMATCH),
        ] {
            let proc = procfs(&line(file_system));
            let fake = Host {
                sys: sys.path(),
                proc: proc.path(),
            };
            let refusal = fake.judge_path(&path, 0).expect_err(file_system);
            assert!(is_refusal(&refusal, text), "{file_system}: {refusal}");
            let refusal = fake.judge_file(file.as_fd(), 0).expect_err(file_system);
            assert!(is_refusal(&refusal, text), "{file_system}: {refusal}");
        }
        let proc = procfs(&line("tmpfs"));
        let fake = Host {
            sys: sys.path(),
            proc: proc.path(),
        };
        fake.judge_path(&path, 0).expect("named tmpfs");
        fake.judge_file(file.as_fd(), 0).expect("named tmpfs");
    }

    /// Fail closed: a missing, malformed, ambiguous or too large mount table,
    /// or one without the mount, is refused.
    #[test]
    fn a_mount_table_that_cannot_answer_is_refused() {
        let (_directory, path, id) = tmpfs_file();
        let sys = tempfile::tempdir().expect("tempdir");
        let tables = [
            String::new(),
            format!("{} 1 0:99 / /x rw - tmpfs none rw\n", id + 1),
            format!("{id} 1 0:99 / /x rw - tmpfs none rw\n{id} 1 0:99 / /y rw - 9p none rw\n"),
            format!("{id} 1 0:99 / /x rw - tmpfs none rw\nnot a line\n"),
            format!("{id} 1 0:99 / /x rw - tmpfs none rw\n\0\n"),
        ];
        for table in &tables {
            let proc = procfs(table);
            let fake = Host {
                sys: sys.path(),
                proc: proc.path(),
            };
            let refusal = fake.judge_path(&path, 0).expect_err(table);
            assert!(
                is_refusal(&refusal, MOUNT_NOT_FOUND),
                "{table:?}: {refusal}"
            );
        }
        let missing = tempfile::tempdir().expect("tempdir");
        let fake = Host {
            sys: sys.path(),
            proc: missing.path(),
        };
        let refusal = fake.judge_path(&path, 0).expect_err("no mount table");
        assert!(is_refusal(&refusal, MOUNT_NOT_FOUND));

        let proc = tempfile::tempdir().expect("tempdir");
        create_dir_all(proc.path().join("self")).expect("mkdir");
        write(proc.path().join("self/mountinfo"), vec![b'\xff'; 8]).expect("write");
        let fake = Host {
            sys: sys.path(),
            proc: proc.path(),
        };
        let refusal = fake.judge_path(&path, 0).expect_err("not UTF-8");
        assert!(is_refusal(&refusal, MOUNT_NOT_FOUND));
        let large = table_of_length(id, MOUNT_TABLE_MAX_LEN + 1);
        write(proc.path().join("self/mountinfo"), large).expect("write");
        let refusal = fake.judge_path(&path, 0).expect_err("too large");
        assert!(is_refusal(&refusal, MOUNT_NOT_FOUND));
    }

    /// A well-formed mount table of `length` bytes whose first line is the
    /// tmpfs mount `id`, filled with lines of another mount; the mount point of
    /// the last one takes up the rest.
    fn table_of_length(id: u64, length: usize) -> String {
        let mut table = format!("{id} 1 0:99 / /x rw - tmpfs none rw\n");
        let filler =
            |mount_point: &str| format!("{} 1 0:98 / /{mount_point} rw - tmpfs none rw\n", id + 1);
        let shortest = filler("").len();
        while length - table.len() >= 2 * shortest + 64 {
            table.push_str(&filler(&"f".repeat(63)));
        }
        let rest = length - table.len() - shortest;
        table.push_str(&filler(&"f".repeat(rest)));
        assert_eq!(table.len(), length);
        table
    }

    /// The cap of the mount table is 16 MiB: a well-formed table of exactly
    /// that size is read whole and answers; one byte more is refused.
    #[test]
    fn a_mount_table_up_to_the_cap_is_read() {
        assert_eq!(MOUNT_TABLE_MAX_LEN, 16 * 1024 * 1024);
        let (_directory, path, id) = tmpfs_file();
        let sys = tempfile::tempdir().expect("tempdir");
        let proc = procfs(&table_of_length(id, MOUNT_TABLE_MAX_LEN));
        let fake = Host {
            sys: sys.path(),
            proc: proc.path(),
        };
        fake.judge_path(&path, 0).expect("a table at the cap");
    }

    /// The real procfs and sysfs refuse a volume of another type, by path and
    /// on the open file.
    #[test]
    fn procfs_is_refused() {
        let proc = Path::new("/proc/self/status");
        let refusal = host().judge_path(proc, 0).expect_err("procfs");
        assert!(is_refusal(&refusal, UNKNOWN_TYPE), "{refusal}");
        let file = std::fs::File::open(proc).expect("open");
        let refusal = host()
            .judge_file(file.as_fd(), 0)
            .expect_err("procfs, open file");
        assert!(is_refusal(&refusal, UNKNOWN_TYPE), "{refusal}");
    }

    /// A missing path is its own error, never a pass.
    #[test]
    fn a_missing_path_is_not_found() {
        let directory = tempfile::tempdir().expect("tempdir");
        let refusal = host()
            .judge_path(&directory.path().join("missing"), 0)
            .expect_err("nothing to ask");
        assert_eq!(refusal.kind(), io::ErrorKind::NotFound);
    }

    /// The device reads of the host take its sysfs and procfs, and every error
    /// of them is the one refusal, never a missing file.
    #[test]
    fn the_device_reads_of_the_host_refuse_what_they_cannot_read() {
        let sys = super::trees::sysfs();
        let proc = tempfile::tempdir().expect("tempdir");
        create_dir_all(proc.path().join("fs/jbd2/vda1-8")).expect("mkdir");
        let fake = Host {
            sys: sys.path(),
            proc: proc.path(),
        };
        assert_eq!(fake.block_device(VDA1).expect("vda1").name, "vda1");
        assert!(fake.has_internal_journal("vda1").expect("journal"));
        assert!(!fake.has_internal_journal("vda").expect("journal"));

        let refusal = fake.block_device(number(8, 0)).expect_err("no entry");
        assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
        let refusal = fake.btrfs_members(LOOP0).expect_err("no btrfs");
        assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
        create_dir_all(sys.path().join("fs/btrfs/uuid/devices")).expect("mkdir");
        crate::test_files::symlink(
            sys.path().join("devices/virtual/block/loop0"),
            sys.path().join("fs/btrfs/uuid/devices/loop0"),
        )
        .expect("member");
        assert_eq!(fake.btrfs_members(LOOP0).expect("members"), vec![LOOP0]);
        let not_a_directory = proc.path().join("fs/jbd2-file");
        write(&not_a_directory, b"x").expect("write");
        let unreadable = Host {
            sys: sys.path(),
            proc: &not_a_directory,
        };
        let refusal = unreadable
            .has_internal_journal("vda1")
            .expect_err("not a directory");
        assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED));
    }

    /// A source must be a block device: a character device, a directory and a
    /// missing path are the one refusal.
    #[test]
    fn a_source_that_is_no_block_device_is_refused() {
        for path in ["/dev/null", "/proc", "/dev/pigeon-missing"] {
            let refusal = host().device_at(Path::new(path)).expect_err(path);
            assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED), "{path}");
        }
    }

    /// The host refuses a loop device by its major number before it reads
    /// sysfs: a loop device on this host or not, bound or not, is refused.
    #[test]
    fn the_host_refuses_a_loop_device_before_it_reads_sysfs() {
        for minor in [0, 7, 255] {
            let refusal =
                judge_device(number(LOOP_MAJOR, minor), &host(), 0).expect_err("a loop device");
            assert!(is_refusal(&refusal, DEVICE_NOT_JUDGED), "{minor}");
        }
    }
}
