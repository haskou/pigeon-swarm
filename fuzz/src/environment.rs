// SPDX-License-Identifier: AGPL-3.0-only
//! What the harness sets up once per process: the bus address of the fake bus, the profile folder of
//! the create chain on tmpfs, and the boot tag the oracles compare names with.
//!
//! The adapter reads `DBUS_SESSION_BUS_ADDRESS` at every port call (its `BusEnvironment::of_process`),
//! so the fake bus is reached through the public port with no change to the product. The address names
//! an abstract socket of this process id, which no other process uses, and it is set before any thread
//! of the harness exists; with the address set, `XDG_RUNTIME_DIR` is never read.

use std::fs;
use std::path::{Path, PathBuf};

use crate::breach::harness_fault;

/// The variable the adapter reads its bus address from (D-Bus specification).
pub const SESSION_BUS_VARIABLE: &str = "DBUS_SESSION_BUS_ADDRESS";

/// Where the kernel names the current boot (the adapter's `boot` module reads the same file).
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// `TMPFS_MAGIC` of `linux/magic.h`: the profile folder must be on a file system that leaves no trace
/// on a disk or a volume.
const TMPFS_MAGIC: u64 = 0x0102_1994;

/// The tmpfs every Linux container mounts.
const TMPFS_ROOT: &str = "/dev/shm";

/// The abstract socket name of the fake bus of this process.
#[must_use]
pub fn bus_name_of_this_process() -> Vec<u8> {
    format!("pigeon-fuzz-bus-{}", std::process::id()).into_bytes()
}

/// The bus address that names [`bus_name_of_this_process`].
#[must_use]
pub fn bus_address_of_this_process() -> String {
    format!(
        "unix:abstract={}",
        String::from_utf8_lossy(&bus_name_of_this_process())
    )
}

/// Points the adapter of this process at the fake bus. Must run before any other thread of the process
/// starts (the `init` of a target, the first line of a test).
pub fn point_the_adapter_at_the_fake_bus() {
    let address = bus_address_of_this_process();
    if std::env::var(SESSION_BUS_VARIABLE).is_ok_and(|set| set == address) {
        return;
    }
    #[expect(
        unsafe_code,
        reason = "the adapter reads its bus address from the environment only; set once per process"
    )]
    // SAFETY: `set_var` is unsafe because another thread may read the environment at the same time. It
    // runs in the `init` of a target or at the start of a test, before the harness starts the fake bus
    // or the adapter its worker, and the value is the same every time, so a later call returns above.
    unsafe {
        std::env::set_var(SESSION_BUS_VARIABLE, address);
    }
}

/// The 32 lowercase hex digits of this boot, read the way the adapter reads them; a harness fault when
/// the file is not the canonical form (the adapter would refuse every name).
#[must_use]
pub fn this_boot_tag() -> String {
    let Ok(contents) = fs::read_to_string(BOOT_ID_PATH) else {
        harness_fault("the boot id cannot be read");
    };
    let digits: String = contents.trim_end_matches('\n').replace('-', "");
    if digits.len() != 32
        || !digits
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        harness_fault("the boot id is not a canonical UUID");
    }
    digits
}

/// A fresh profile folder of this process on tmpfs, for the profile lock and the attempt list of the
/// create chain; removed by [`ProfileFolder`]'s drop. A harness fault when tmpfs is not there.
#[must_use]
pub fn profile_folder() -> ProfileFolder {
    let path = Path::new(TMPFS_ROOT).join(format!("pigeon-fuzz-profile-{}", std::process::id()));
    // A folder of an earlier process with the same id (a reused id) starts empty.
    drop(fs::remove_dir_all(&path));
    if fs::create_dir_all(&path).is_err() {
        harness_fault("the profile folder cannot be created under /dev/shm");
    }
    if !is_on_tmpfs(&path) {
        harness_fault("the profile folder is not on tmpfs");
    }
    ProfileFolder { path }
}

fn is_on_tmpfs(path: &Path) -> bool {
    rustix::fs::statfs(path).is_ok_and(|stat| u64::try_from(stat.f_type).ok() == Some(TMPFS_MAGIC))
}

/// A profile folder on tmpfs, removed with everything in it when dropped.
pub struct ProfileFolder {
    path: PathBuf,
}

impl ProfileFolder {
    /// The database path of the profile: the profile lock and the attempt list are its siblings.
    #[must_use]
    pub fn database(&self) -> PathBuf {
        self.path.join("profile.db")
    }

    /// The folder.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ProfileFolder {
    fn drop(&mut self) {
        // A folder already gone is the state the drop asks for.
        drop(fs::remove_dir_all(&self.path));
    }
}
