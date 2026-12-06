// SPDX-License-Identifier: AGPL-3.0-only
//! The Linux judgement of a volume: whether the mount that holds a file is a
//! local file system that keeps the owner of each file and enforces the mode it
//! shows, on devices that are not files of another volume.
//!
//! Two gates, both of which must pass, for the open file and for a path:
//! 1. the name gate: the mount of the file is found in `/proc/self/mountinfo`
//!    by its mount id (`statx` with `STATX_MNT_ID`; a kernel before 5.8 gives
//!    none, and then the device number `statx` reports is matched with field 3),
//!    and the type after the ` - ` separator must be on [`LOCAL_FILE_SYSTEMS`];
//! 2. the magic gate: `f_type` of `statfs` must be the magic that belongs to
//!    that name. A share of a virtual machine host on 9p passes the `f_type` of
//!    the host's own volume (ext4 on the host is ext4 here), so `f_type` alone
//!    is no answer; the name alone is not either, so both are asked.
//!
//! A mount with an id mapping (`idmapped` among the options of field 6) is
//! refused before both gates: the owner it shows is not the owner on the disk.
//! No entry, several entries that disagree, or a mount table that cannot be
//! read or parsed is a refusal (fail closed). The type is compared as the
//! unsigned bit pattern of the word at its native width ([`FileSystemWord`]),
//! never sign-extended.
//!
//! Then the devices that hold the bytes of the volume ([`judge_mount`]): tmpfs
//! has none; ext2/3/4 and xfs the device of field 3; btrfs every member of the
//! file system (`/sys/fs/btrfs/<uuid>/devices`), found from the device the
//! mount table names; bcachefs every member the mount table names. Each device
//! is followed down through sysfs ([`judge_device`]): a partition to its disk,
//! a stacked device (device mapper, md) to each device below it, at most
//! [`MAX_DEPTH`] levels deep. A loop device anywhere below is refused: its bytes
//! are a file that nothing here can prove the identity of (see
//! [`judge_device`]). A device whose bytes could sit elsewhere
//! and that sysfs or procfs does not show is refused: an ext3/ext4 without an
//! internal journal (an external journal device; `/proc/fs/jbd2`), and an xfs
//! with an external log or realtime device.
//!
//! The readers of sysfs and procfs take their root as an argument, so the tests
//! run them on a tree the test builds, on every unix host. Notes: ADR 0008
//! section 2.10.2, `key_files/volume.rs`.

use std::io;
use std::path::Path;

#[cfg(unix)]
use crate::key_files::ReadError;
#[cfg(unix)]
use crate::key_files::read::read_bounded_unjudged;

/// The local file systems admitted on Linux, each with the magic `statfs`
/// reports for it (`include/uapi/linux/magic.h`): their kernel driver keeps the
/// owner of each file and enforces the mode it shows. Overlayfs (a layer can be
/// a network or virtual machine share), ZFS (an `NFSv4` access control list can
/// grant what the mode does not show) and f2fs (its extra devices are not judged
/// here) are not on it.
pub(super) const LOCAL_FILE_SYSTEMS: [(&str, u64); 7] = [
    ("ext2", 0xEF53),
    ("ext3", 0xEF53),
    ("ext4", 0xEF53),
    ("xfs", 0x5846_5342),
    ("btrfs", 0x9123_683E),
    ("bcachefs", 0xCA45_1A4E),
    ("tmpfs", 0x0102_1994),
];

/// How many levels of devices are followed below the mount of the judged
/// file; a deeper stack is refused.
pub(super) const MAX_DEPTH: usize = 8;

/// The major number of the loop devices (`LOOP_MAJOR` of `include/uapi/linux/major.h`).
pub(super) const LOOP_MAJOR: u32 = 7;

/// `STATX_MNT_ID` of `include/uapi/linux/stat.h`: `stx_mnt_id` was filled in.
pub(super) const STATX_MNT_ID: u32 = 0x0000_1000;

/// The cap of the read of the mount table; a larger one is refused.
#[cfg(target_os = "linux")]
const MOUNT_TABLE_MAX_LEN: usize = 16 * 1024 * 1024;

/// The cap of the read of one sysfs value (a device number). The readers of
/// sysfs and procfs run on unix only (the host, and the tests of a tree).
#[cfg(unix)]
const SYSFS_VALUE_MAX_LEN: usize = 8192;

/// The text of the refusal of a type not on the list: no path, no secret.
pub(crate) const UNKNOWN_TYPE: &str = "the volume is not a local file system known to keep owners (a \
                                       network share, a user-space or virtual machine share, or an \
                                       unknown type), so no file on it is proven owner-only";

/// The text of the refusal of a magic that is not the one of the type the
/// mount table names.
pub(super) const TYPE_MISMATCH: &str = "the volume reports another file system type than the mount \
                                        table names, so no file on it is proven owner-only";

/// The text of the refusal of a mount that is not found once, with one type,
/// in the mount table, or of a mount table that cannot be read or parsed.
pub(super) const MOUNT_NOT_FOUND: &str = "the mount of the volume is not found once and unchanged in \
                                          the mount table, so no file on it is proven owner-only";

/// The text of the refusal of a device under the volume that is not proven to
/// keep its bytes on this machine.
pub(super) const DEVICE_NOT_JUDGED: &str = "a device under the volume (a loop device, a member device, \
                                            an external journal or log) is not proven local, so no file \
                                            on it is proven owner-only";

/// The text of the refusal of a mount with an id mapping.
pub(super) const IDMAPPED: &str = "the volume is mounted with an id mapping, so a file shown as the \
                                   user's own belongs to another user on the disk, and no file on it \
                                   is proven owner-only";

/// The text of the refusal of a path that named another file between two reads.
pub(super) const PATH_CHANGED: &str = "the path named another file while its volume was judged";

/// One of the fixed refusals: [`io::ErrorKind::Unsupported`] with `text`.
fn refusal(text: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, text)
}

/// The number of a device: the major and the minor number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DeviceNumber {
    /// The major number (the driver).
    pub(super) major: u32,
    /// The minor number (the device of that driver).
    pub(super) minor: u32,
}

impl DeviceNumber {
    /// The number written `major:minor` in decimal, as the mount table and
    /// sysfs write it; `None` for any other text.
    pub(super) fn parse(text: &str) -> Option<Self> {
        let (major, minor) = text.split_once(':')?;
        Some(Self {
            major: decimal(major)?,
            minor: decimal(minor)?,
        })
    }
}

/// A decimal number of ASCII digits only (no sign, no space); `None` otherwise.
fn decimal<N: std::str::FromStr>(text: &str) -> Option<N> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// How the mount of a file is found in the mount table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MountKey {
    /// By the mount id (field 1), which `statx` gave.
    Id(u64),
    /// By the device number (field 3), on a kernel whose `statx` gives no
    /// mount id.
    Device(DeviceNumber),
}

/// The key of the mount of a file from what `statx` filled in: the mount id
/// when `mask` has [`STATX_MNT_ID`], the device number otherwise.
pub(super) fn mount_key(mask: u32, mount_id: u64, device: DeviceNumber) -> MountKey {
    if mask & STATX_MNT_ID == 0 {
        MountKey::Device(device)
    } else {
        MountKey::Id(mount_id)
    }
}

/// One line of the mount table, the fields this module reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MountEntry<'t> {
    /// Field 1: the mount id.
    pub(super) id: u64,
    /// Field 3: the device number of the file system.
    pub(super) device: DeviceNumber,
    /// Field 6: the options of this mount, separated by commas (`idmapped`
    /// among them for a mount with an id mapping).
    pub(super) mount_options: &'t str,
    /// The field after the separator: the type of the file system.
    pub(super) file_system: &'t str,
    /// The source of the mount (a device path, or a name such as `tmpfs`).
    pub(super) source: &'t str,
    /// The options of the superblock, separated by commas.
    pub(super) options: &'t str,
}

impl MountEntry<'_> {
    /// Whether this entry is the one `key` names.
    fn is(&self, key: MountKey) -> bool {
        match key {
            MountKey::Id(id) => self.id == id,
            MountKey::Device(device) => self.device == device,
        }
    }
}

/// One line of `/proc/self/mountinfo`: `id parent major:minor root mount-point
/// options [optional fields] - type source super-options`, fields separated by
/// one space (a space inside a field is written `\040`). `None` for a line of
/// any other shape.
fn parse_line(line: &str) -> Option<MountEntry<'_>> {
    let fields: Vec<&str> = line.split(' ').collect();
    let separator = 6 + fields.get(6..)?.iter().position(|&field| field == "-")?;
    let &[file_system, source, options] = fields.get(separator + 1..)? else {
        return None;
    };
    if file_system.is_empty() {
        return None;
    }
    Some(MountEntry {
        id: decimal(fields.first()?)?,
        device: DeviceNumber::parse(fields.get(2)?)?,
        mount_options: fields.get(5)?,
        file_system,
        source,
        options,
    })
}

/// Every line of the mount table `text`; one line of another shape refuses the
/// whole table (fail closed).
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] with [`MOUNT_NOT_FOUND`] for a line that is
/// not a mount table line.
pub(super) fn parse_mount_table(text: &str) -> io::Result<Vec<MountEntry<'_>>> {
    text.lines()
        .map(|line| parse_line(line).ok_or_else(|| refusal(MOUNT_NOT_FOUND)))
        .collect()
}

/// The entry `key` names: there must be one, and every entry it names must
/// agree on the type, the device, whether the mount has an id mapping, the
/// source and the options of the superblock. Other options of the mount may
/// differ: on a kernel without mount ids, two binds of one device (one of them
/// read-only) are one file system.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] with [`MOUNT_NOT_FOUND`] for no entry or for
/// entries that disagree.
pub(super) fn find_mount<'t>(
    entries: &[MountEntry<'t>],
    key: MountKey,
) -> io::Result<MountEntry<'t>> {
    let mut found = entries.iter().filter(|entry| entry.is(key));
    let first = *found.next().ok_or_else(|| refusal(MOUNT_NOT_FOUND))?;
    let agrees = |other: &&MountEntry<'_>| {
        other.file_system == first.file_system
            && other.device == first.device
            && is_idmapped(other.mount_options) == is_idmapped(first.mount_options)
            && other.source == first.source
            && other.options == first.options
    };
    if found.all(|other| agrees(&other)) {
        Ok(first)
    } else {
        Err(refusal(MOUNT_NOT_FOUND))
    }
}

/// The two gates over one mount: the type the mount table names must be on
/// [`LOCAL_FILE_SYSTEMS`], and `magic` (the bits of `f_type`) must be the one
/// of that type.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`]: [`UNKNOWN_TYPE`] for a type not on the
/// list, [`TYPE_MISMATCH`] for another magic.
pub(super) fn refuse_unless_pair(file_system: &str, magic: u64) -> io::Result<()> {
    let (_, expected) = LOCAL_FILE_SYSTEMS
        .iter()
        .find(|(name, _)| *name == file_system)
        .ok_or_else(|| refusal(UNKNOWN_TYPE))?;
    if *expected == magic {
        Ok(())
    } else {
        Err(refusal(TYPE_MISMATCH))
    }
}

/// Refuses a mount whose options (field 6) name `idmapped` (Linux 5.12 and
/// later): through it the kernel shows the owner of each file mapped, so a file
/// owned "by the user" here is stored with another user's id, and that user
/// reads it through any other mount of the same file system. The Linux
/// counterpart of `MNT_IGNORE_OWNERSHIP`, which the Apple judgement refuses.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] with [`IDMAPPED`].
pub(super) fn refuse_idmapped(mount_options: &str) -> io::Result<()> {
    if is_idmapped(mount_options) {
        Err(refusal(IDMAPPED))
    } else {
        Ok(())
    }
}

/// Whether the options of a mount (field 6) name the option `idmapped`.
fn is_idmapped(mount_options: &str) -> bool {
    mount_options.split(',').any(|option| option == "idmapped")
}

/// The judgement of one entry of the mount table before its devices: no id
/// mapping ([`refuse_idmapped`]), then both gates ([`refuse_unless_pair`]).
///
/// # Errors
///
/// Those of [`refuse_idmapped`] and of [`refuse_unless_pair`].
pub(super) fn refuse_unless_kept(entry: &MountEntry<'_>, magic: u64) -> io::Result<()> {
    refuse_idmapped(entry.mount_options)?;
    refuse_unless_pair(entry.file_system, magic)
}

/// The `f_type` word of `statfs` (`rustix::fs::FsWord`: `i32` or `i64` as the
/// C `long` of the target, `u32` on a few), read as its unsigned bit pattern at
/// its own width: a 32-bit word is zero-extended, so a magic with the high bit
/// set (btrfs, f2fs) is the same number on every target.
pub(super) trait FileSystemWord: Copy {
    /// The bits of the word, zero-extended to 64 bits.
    fn bits(self) -> u64;
}

impl FileSystemWord for i32 {
    fn bits(self) -> u64 {
        u64::from(self.cast_unsigned())
    }
}

impl FileSystemWord for i64 {
    fn bits(self) -> u64 {
        self.cast_unsigned()
    }
}

impl FileSystemWord for u32 {
    fn bits(self) -> u64 {
        u64::from(self)
    }
}

/// A block device as sysfs shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct BlockDevice {
    /// The kernel's name of the device (`vda1`, `dm-0`, `loop0`).
    pub(super) name: String,
    /// Whether sysfs shows it as a loop device bound to a file (a `loop`
    /// directory in its own).
    pub(super) is_loop: bool,
    /// The devices that hold its bytes: the disk of a partition, the devices
    /// below a stacked device.
    pub(super) lower: Vec<DeviceNumber>,
}

/// What the judgement of the devices asks the system. The host answers from
/// sysfs and procfs; a test answers from a table.
pub(super) trait Devices {
    /// The block device `device`.
    ///
    /// # Errors
    ///
    /// Sysfs does not show it, or a value of it cannot be read.
    fn block_device(&self, device: DeviceNumber) -> io::Result<BlockDevice>;

    /// Every member of the btrfs file system that `member` is a member of.
    ///
    /// # Errors
    ///
    /// No btrfs file system has `member`, or sysfs cannot be read.
    fn btrfs_members(&self, member: DeviceNumber) -> io::Result<Vec<DeviceNumber>>;

    /// Whether the ext3/ext4 file system on the device named `device_name` has
    /// its journal inside itself.
    ///
    /// # Errors
    ///
    /// Procfs cannot be read.
    fn has_internal_journal(&self, device_name: &str) -> io::Result<bool>;

    /// The number of the block device at `path` (a source in the mount table).
    ///
    /// # Errors
    ///
    /// `path` is not a block device, or it cannot be read.
    fn device_at(&self, path: &Path) -> io::Result<DeviceNumber>;
}

/// The device of field 3 of a type that keeps its bytes on one block device:
/// an anonymous device (major 0) names none, so it is refused.
fn block_backed(device: DeviceNumber) -> io::Result<DeviceNumber> {
    if device.major == 0 {
        Err(refusal(DEVICE_NOT_JUDGED))
    } else {
        Ok(device)
    }
}

/// A source of the mount table as the path of a device: absolute, and with no
/// escape (`\040` and the like), which is refused rather than decoded.
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] with [`DEVICE_NOT_JUDGED`] for anything else.
pub(super) fn source_path(source: &str) -> io::Result<&Path> {
    if source.starts_with('/') && !source.contains('\\') {
        Ok(Path::new(source))
    } else {
        Err(refusal(DEVICE_NOT_JUDGED))
    }
}

/// Whether the superblock options of an xfs mount name an external log or
/// realtime device, whose bytes are not judged here.
pub(super) fn names_external_xfs_device(options: &str) -> bool {
    options
        .split(',')
        .any(|option| option.starts_with("logdev=") || option.starts_with("rtdev="))
}

/// Judges the devices that hold the bytes of the mount `entry`, `depth` levels
/// below the judged file (see the module documentation for each type).
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] for a device that is refused or that cannot
/// be judged; [`UNKNOWN_TYPE`] for a type not on the list; the errors of
/// `devices`.
pub(super) fn judge_mount(
    entry: &MountEntry<'_>,
    devices: &impl Devices,
    depth: usize,
) -> io::Result<()> {
    let below = match entry.file_system {
        "tmpfs" => Vec::new(),
        "ext2" => vec![block_backed(entry.device)?],
        "ext3" | "ext4" => {
            let device = block_backed(entry.device)?;
            let name = devices.block_device(device)?.name;
            if !devices.has_internal_journal(&name)? {
                return Err(refusal(DEVICE_NOT_JUDGED));
            }
            vec![device]
        }
        "xfs" => {
            if names_external_xfs_device(entry.options) {
                return Err(refusal(DEVICE_NOT_JUDGED));
            }
            vec![block_backed(entry.device)?]
        }
        "btrfs" => devices.btrfs_members(devices.device_at(source_path(entry.source)?)?)?,
        "bcachefs" => entry
            .source
            .split(':')
            .map(|member| devices.device_at(source_path(member)?))
            .collect::<io::Result<_>>()?,
        _ => return Err(refusal(UNKNOWN_TYPE)),
    };
    below
        .into_iter()
        .try_for_each(|device| judge_device(device, devices, depth))
}

/// Judges the block device `device`, `depth` levels below the judged file: a
/// loop device is refused, any other device is judged by every device below it.
///
/// A loop device keeps its bytes in a file, and nothing here proves which file:
/// the path sysfs shows (`loop/backing_file`) is the text of the kernel's
/// `d_path`, which names another file once the mount of the backing file is
/// lazily unmounted, or when the loop device was set up in another mount
/// namespace, and the identity the kernel keeps (`LOOP_GET_STATUS64`) needs an
/// `ioctl` that this crate, which forbids `unsafe`, does not make (and that a
/// user outside the group `disk` cannot make). The backing file may sit on a
/// share or be readable by every local user, so the volume is refused (fail
/// closed).
///
/// # Errors
///
/// [`io::ErrorKind::Unsupported`] with [`DEVICE_NOT_JUDGED`] past
/// [`MAX_DEPTH`] and for a loop device (major [`LOOP_MAJOR`], or one sysfs
/// shows bound to a file); the errors of `devices`.
pub(super) fn judge_device(
    device: DeviceNumber,
    devices: &impl Devices,
    depth: usize,
) -> io::Result<()> {
    if depth >= MAX_DEPTH || device.major == LOOP_MAJOR {
        return Err(refusal(DEVICE_NOT_JUDGED));
    }
    let block = devices.block_device(device)?;
    if block.is_loop {
        return Err(refusal(DEVICE_NOT_JUDGED));
    }
    block
        .lower
        .into_iter()
        .try_for_each(|lower| judge_device(lower, devices, depth + 1))
}

/// Reads one small value of sysfs or procfs whole, as text.
///
/// # Errors
///
/// The error of the read; [`io::ErrorKind::NotFound`] for a missing file;
/// [`io::ErrorKind::InvalidData`] for a value past the cap or not UTF-8.
#[cfg(unix)]
fn read_value(path: &Path, max_len: usize) -> io::Result<String> {
    let bytes = read_bounded_unjudged(path, max_len).map_err(|error| match error {
        ReadError::NotFound => io::Error::from(io::ErrorKind::NotFound),
        ReadError::TooLarge => io::Error::from(io::ErrorKind::InvalidData),
        ReadError::Io(error) => error,
    })?;
    String::from_utf8(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

/// `Ok(None)` for a missing file, the value otherwise.
#[cfg(unix)]
fn optional<T>(read: io::Result<T>) -> io::Result<Option<T>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The device number in the `dev` file of the sysfs directory `directory`.
#[cfg(unix)]
fn read_device_number(directory: &Path) -> io::Result<DeviceNumber> {
    let text = read_value(&directory.join("dev"), SYSFS_VALUE_MAX_LEN)?;
    DeviceNumber::parse(text.strip_suffix('\n').unwrap_or(&text))
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

/// The block device `device` as the sysfs mounted at `sys` shows it: its
/// directory `dev/block/<major>:<minor>` must be there (a device with no entry
/// is never taken as "no loop"); a `loop` directory in it makes it a loop
/// device bound to a file; a `partition` file in it makes the directory above
/// it (the disk) a device below; and every entry of `slaves` is a device below.
///
/// # Errors
///
/// The error of a read other than a missing optional file;
/// [`io::ErrorKind::InvalidData`] for a value of another shape.
#[cfg(unix)]
pub(super) fn read_block_device(sys: &Path, device: DeviceNumber) -> io::Result<BlockDevice> {
    let named = sys
        .join("dev/block")
        .join(format!("{}:{}", device.major, device.minor));
    let directory = std::fs::canonicalize(named)?;
    let name = directory
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?
        .to_owned();
    let is_loop = optional(std::fs::symlink_metadata(directory.join("loop")))?.is_some();
    let mut lower = Vec::new();
    if optional(std::fs::symlink_metadata(directory.join("partition")))?.is_some() {
        let disk = directory
            .parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        lower.push(read_device_number(disk)?);
    }
    if let Some(slaves) = optional(std::fs::read_dir(directory.join("slaves")))? {
        for slave in slaves {
            lower.push(read_device_number(&slave?.path())?);
        }
    }
    Ok(BlockDevice {
        name,
        is_loop,
        lower,
    })
}

/// Every member of the btrfs file system that has `member`, as the sysfs
/// mounted at `sys` lists them (`fs/btrfs/<uuid>/devices/<name>`).
///
/// # Errors
///
/// [`io::ErrorKind::NotFound`] when no btrfs file system has `member`; the
/// error of a read.
#[cfg(unix)]
pub(super) fn read_btrfs_members(
    sys: &Path,
    member: DeviceNumber,
) -> io::Result<Vec<DeviceNumber>> {
    for file_system in std::fs::read_dir(sys.join("fs/btrfs"))? {
        let Some(listed) = optional(std::fs::read_dir(file_system?.path().join("devices")))? else {
            continue;
        };
        let members = listed
            .map(|entry| read_device_number(&entry?.path()))
            .collect::<io::Result<Vec<_>>>()?;
        if members.contains(&member) {
            return Ok(members);
        }
    }
    Err(io::Error::from(io::ErrorKind::NotFound))
}

/// Whether the procfs mounted at `proc` lists the journal of the ext3/ext4 file
/// system on `device_name` as one inside it: `fs/jbd2/<device_name>-<inode>`.
/// An external journal is listed by the name of its own device, and a file
/// system without a journal not at all; neither is an internal journal.
///
/// # Errors
///
/// The error of a read other than a missing `fs/jbd2` (no journal is open).
#[cfg(unix)]
pub(super) fn read_has_internal_journal(proc: &Path, device_name: &str) -> io::Result<bool> {
    let Some(journals) = optional(std::fs::read_dir(proc.join("fs/jbd2")))? else {
        return Ok(false);
    };
    for journal in journals {
        let name = journal?.file_name();
        let inode = name
            .to_str()
            .and_then(|name| name.strip_prefix(device_name))
            .and_then(|rest| rest.strip_prefix('-'));
        if inode.and_then(decimal::<u64>).is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The host: the sysfs and procfs it reads, and the real reads of a volume.
#[cfg(target_os = "linux")]
pub(super) struct Host<'r> {
    /// Where sysfs is mounted (`/sys`).
    pub(super) sys: &'r Path,
    /// Where procfs is mounted (`/proc`).
    pub(super) proc: &'r Path,
}

/// The host as it is mounted.
#[cfg(target_os = "linux")]
pub(super) fn host() -> Host<'static> {
    Host {
        sys: Path::new("/sys"),
        proc: Path::new("/proc"),
    }
}

/// Any error of a device read is the refusal [`DEVICE_NOT_JUDGED`]: a device
/// that cannot be read is never a pass, and never reads as a missing file.
#[cfg(target_os = "linux")]
fn device_error(_: io::Error) -> io::Error {
    refusal(DEVICE_NOT_JUDGED)
}

/// What `statx` tells about one file: the key of its mount and its identity.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    /// The key of its mount in the mount table.
    mount: MountKey,
    /// Its device number.
    device: DeviceNumber,
    /// Its inode number.
    inode: u64,
}

#[cfg(target_os = "linux")]
impl Identity {
    /// The identity `statx` gave.
    fn of(status: &rustix::fs::Statx) -> Self {
        let device = DeviceNumber {
            major: status.stx_dev_major,
            minor: status.stx_dev_minor,
        };
        Self {
            mount: mount_key(status.stx_mask, status.stx_mnt_id, device),
            device,
            inode: status.stx_ino,
        }
    }
}

#[cfg(target_os = "linux")]
impl Host<'_> {
    /// The mount table of this process, read whole under a cap.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::Unsupported`] with [`MOUNT_NOT_FOUND`] for a missing,
    /// too large or non-UTF-8 table; the error of the read otherwise.
    fn mount_table(&self) -> io::Result<String> {
        read_value(&self.proc.join("self/mountinfo"), MOUNT_TABLE_MAX_LEN).map_err(|error| {
            match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData => refusal(MOUNT_NOT_FOUND),
                _ => error,
            }
        })
    }

    /// Both gates and the devices for a file whose mount `identity` names and
    /// whose `f_type` is `magic`.
    fn judge(&self, identity: Identity, magic: u64, depth: usize) -> io::Result<()> {
        let table = self.mount_table()?;
        let entries = parse_mount_table(&table)?;
        let entry = find_mount(&entries, identity.mount)?;
        refuse_unless_kept(&entry, magic)?;
        judge_mount(&entry, self, depth)
    }

    /// Judges the volume of the open file `file`, `depth` levels below the
    /// judged file.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::Unsupported`] for a volume that is refused; the error of
    /// `statx` or `fstatfs`.
    pub(super) fn judge_file(
        &self,
        file: std::os::fd::BorrowedFd<'_>,
        depth: usize,
    ) -> io::Result<()> {
        use rustix::fs::{AtFlags, StatxFlags, fstatfs, statx};
        let identity = Identity::of(&statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)?);
        let magic = fstatfs(file)?.f_type.bits();
        self.judge(identity, magic, depth)
    }

    /// Judges the volume that holds `path` (links followed), `depth` levels below
    /// the judged file. The path is read three times, `statx`, `statfs`,
    /// `statx`, and the two `statx` must name one file, so that both gates speak
    /// of it; the open file of [`Host::judge_file`] is the stronger answer.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::Unsupported`] for a volume that is refused,
    /// [`PATH_CHANGED`] for a path that named another file in between; the error
    /// of `statx` or `statfs` ([`io::ErrorKind::NotFound`] for a missing path).
    pub(super) fn judge_path(&self, path: &Path, depth: usize) -> io::Result<()> {
        use rustix::fs::{AtFlags, CWD, StatxFlags, statfs, statx};
        let read = || {
            statx(CWD, path, AtFlags::empty(), StatxFlags::MNT_ID)
                .map(|status| Identity::of(&status))
        };
        let before = read()?;
        let magic = statfs(path)?.f_type.bits();
        if read()? != before {
            return Err(refusal(PATH_CHANGED));
        }
        self.judge(before, magic, depth)
    }
}

#[cfg(target_os = "linux")]
impl Devices for Host<'_> {
    fn block_device(&self, device: DeviceNumber) -> io::Result<BlockDevice> {
        read_block_device(self.sys, device).map_err(device_error)
    }

    fn btrfs_members(&self, member: DeviceNumber) -> io::Result<Vec<DeviceNumber>> {
        read_btrfs_members(self.sys, member).map_err(device_error)
    }

    fn has_internal_journal(&self, device_name: &str) -> io::Result<bool> {
        read_has_internal_journal(self.proc, device_name).map_err(device_error)
    }

    fn device_at(&self, path: &Path) -> io::Result<DeviceNumber> {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        let metadata = std::fs::metadata(path).map_err(device_error)?;
        if !metadata.file_type().is_block_device() {
            return Err(refusal(DEVICE_NOT_JUDGED));
        }
        Ok(DeviceNumber {
            major: rustix::fs::major(metadata.rdev()),
            minor: rustix::fs::minor(metadata.rdev()),
        })
    }
}

#[cfg(test)]
mod tests;
