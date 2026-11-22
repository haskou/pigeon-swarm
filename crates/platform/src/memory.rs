// SPDX-License-Identifier: AGPL-3.0-only
//! How much memory the process may take now: the [`MemoryProbe`] port of the
//! password KDF (ADR 0002 sections 2.4 and 2.5).
//!
//! `pigeon-crypto` asks this port before it allocates an Argon2 matrix of
//! 256 MiB to 1 GiB, and before it raises the parameters on unlock. It only
//! ever receives an `Option<MemInfo>`: the platform code stays here (spec
//! §2.2), and `None` means "unknown".
//!
//! Contract of every implementation (ADR 0002 section 2.5):
//!
//! - [`MemInfo::available`] is a **lower bound** of the memory the process can
//!   take right now without swapping or being killed. It is never the total RAM.
//! - [`MemInfo::total`] is the physical RAM, or the container limit when that is
//!   smaller.
//! - When a reading is not possible, the answer is `None`, never a guess: an
//!   unknown reading lets an unlock proceed without the advisory question and
//!   forbids every parameter raise (fail closed).
//!
//! [`SystemMemoryProbe`] per target:
//!
//! - **Linux and Android**: `MemAvailable` and `MemTotal` of `/proc/meminfo`,
//!   each clamped by the cgroup v2 limits of the process's own cgroup and of every
//!   ancestor up to the root of the hierarchy (`memory.max` - `memory.current` for
//!   `available`, `memory.max` for `total`). A container or flatpak limit is
//!   invisible to `MemAvailable`, which is why the clamp exists. A kernel
//!   without `MemAvailable` (before 3.14) gives `None`.
//! - **Browser (`wasm32`)**: `None`. Browsers do not expose free memory
//!   reliably, so the web never raises the parameters (ADR 0002 section 2.8).
//! - **Every other target (macOS, Windows, ...)**: `None` for now. The ADR's
//!   readings there (macOS free + inactive + purgeable pages, Windows
//!   `ullAvailPhys` of `GlobalMemoryStatusEx`) need either `unsafe` system calls,
//!   which this crate forbids, or a binding crate that no ADR fixes yet; the
//!   choice is open on card PS-021. `None` is the safe answer of the contract:
//!   unlock still works and parameters are never raised on a reading that does
//!   not exist.

/// One reading of the memory figures, in bytes.
///
/// Not a secret; it carries no data of the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemInfo {
    /// A lower bound of the bytes the process can allocate now without swapping
    /// or being killed (never the total RAM).
    pub available: u64,
    /// Physical RAM in bytes, or the container limit when that is smaller.
    pub total: u64,
}

/// The port: one fresh reading per call.
///
/// Implementations must not cache a reading: the KDF reads twice in one unlock
/// (before the first derivation and again right before a raised one, ADR 0002
/// section 2.5 step 4) and needs the second value to be current.
pub trait MemoryProbe: Send + Sync {
    /// The current figures, or `None` when they cannot be read on this target.
    fn read(&self) -> Option<MemInfo>;
}

/// The probe of the running operating system (see the module documentation
/// for what each target reports).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemMemoryProbe;

impl MemoryProbe for SystemMemoryProbe {
    fn read(&self) -> Option<MemInfo> {
        read_system()
    }
}

/// Bytes per KiB, the unit of `/proc/meminfo`.
#[cfg(any(target_os = "linux", target_os = "android", test))]
const BYTES_PER_KIB: u64 = 1024;

/// The root of the cgroup v2 hierarchy as mounted on Linux.
#[cfg(any(target_os = "linux", target_os = "android"))]
const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_system() -> Option<MemInfo> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let own_cgroup = std::fs::read_to_string("/proc/self/cgroup").ok();
    let reading = parse_meminfo(&meminfo)?;
    let limits = own_cgroup
        .as_deref()
        .and_then(cgroup_v2_path)
        .map(|path| read_cgroup_limits(std::path::Path::new(CGROUP_V2_ROOT), path))
        .unwrap_or_default();
    Some(clamp_by_cgroup_limits(reading, &limits))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn read_system() -> Option<MemInfo> {
    None
}

/// `MemAvailable` and `MemTotal` of a `/proc/meminfo` text, in bytes.
///
/// `None` if either line is missing or malformed: an unknown reading, never a
/// guess (in particular `MemFree` is not used instead of `MemAvailable`, it
/// ignores reclaimable page cache and would read low or high depending on the
/// kernel's accounting).
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_meminfo(text: &str) -> Option<MemInfo> {
    let field = |name: &str| -> Option<u64> {
        let line = text.lines().find(|line| line.starts_with(name))?;
        let mut words = line[name.len()..].split_whitespace();
        let kib: u64 = words.next()?.parse().ok()?;
        if words.next() != Some("kB") || words.next().is_some() {
            return None;
        }
        kib.checked_mul(BYTES_PER_KIB)
    };
    let available = field("MemAvailable:")?;
    let total = field("MemTotal:")?;
    Some(MemInfo {
        available: available.min(total),
        total,
    })
}

/// The cgroup v2 path of the process from a `/proc/self/cgroup` text: the
/// `0::<path>` line (cgroup v1 lines have a non-zero hierarchy id and are
/// ignored; a pure v1 system has no v2 limit to read).
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn cgroup_v2_path(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .filter(|path| path.starts_with('/'))
}

/// The `memory.max` and `memory.current` of one cgroup, when it has a limit.
#[cfg(any(target_os = "linux", target_os = "android", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CgroupLimit {
    max: u64,
    current: u64,
}

/// The limits of `own_path` and of each of its ancestors below `root`.
///
/// A level without a `memory.max` file (the root of the hierarchy) or with the
/// value `max` (no limit) contributes nothing. Everything else fails closed
/// (code review CR-PS021): a `memory.max` that exists but cannot be read or
/// parsed counts as fully used (no memory left at that level), and a numeric
/// `memory.max` with an unreadable `memory.current` counts as fully used too
/// (`current = max`). An unreadable value can only lower the result.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn read_cgroup_limits(root: &std::path::Path, own_path: &str) -> Vec<CgroupLimit> {
    let mut limits = Vec::new();
    let mut relative = std::path::PathBuf::from(own_path.trim_start_matches('/'));
    loop {
        let directory = root.join(&relative);
        if let Some(limit) = read_level(&directory) {
            limits.push(limit);
        }
        if !relative.pop() {
            break;
        }
    }
    limits
}

/// One level of [`read_cgroup_limits`].
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn read_level(directory: &std::path::Path) -> Option<CgroupLimit> {
    const FULLY_USED: CgroupLimit = CgroupLimit {
        max: u64::MAX,
        current: u64::MAX,
    };
    let text = match std::fs::read_to_string(directory.join("memory.max")) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(FULLY_USED),
    };
    let text = text.trim();
    if text == "max" {
        return None;
    }
    let Ok(max) = text.parse::<u64>() else {
        return Some(FULLY_USED);
    };
    let current = std::fs::read_to_string(directory.join("memory.current"))
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(max);
    Some(CgroupLimit { max, current })
}

/// `reading` lowered by every cgroup limit: `available` by what is left under
/// each limit, `total` by each limit.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn clamp_by_cgroup_limits(reading: MemInfo, limits: &[CgroupLimit]) -> MemInfo {
    limits.iter().fold(reading, |reading, limit| MemInfo {
        available: reading
            .available
            .min(limit.max.saturating_sub(limit.current)),
        total: reading.total.min(limit.max),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMINFO: &str = "MemTotal:        4028560 kB\n\
                           MemFree:          812344 kB\n\
                           MemAvailable:    3315712 kB\n\
                           Buffers:           52020 kB\n";

    #[test]
    fn meminfo_gives_available_and_total_in_bytes() {
        assert_eq!(
            parse_meminfo(MEMINFO),
            Some(MemInfo {
                available: 3_315_712 * 1024,
                total: 4_028_560 * 1024,
            })
        );
    }

    #[test]
    fn meminfo_without_mem_available_is_unknown_not_mem_free() {
        let old_kernel = "MemTotal:        4028560 kB\nMemFree:          812344 kB\n";
        assert_eq!(parse_meminfo(old_kernel), None);
    }

    #[test]
    fn malformed_meminfo_lines_are_unknown() {
        for text in [
            "MemTotal: 10 kB\nMemAvailable: x kB\n",
            "MemTotal: 10 kB\nMemAvailable: 5 MB\n",
            "MemTotal: 10 kB\nMemAvailable: 5\n",
            "MemTotal: 10 kB\nMemAvailable: 5 kB extra\n",
            "MemTotal: 18446744073709551615 kB\nMemAvailable: 5 kB\n",
            "",
        ] {
            assert_eq!(parse_meminfo(text), None, "{text:?}");
        }
    }

    #[test]
    fn available_is_never_reported_above_total() {
        let text = "MemTotal: 10 kB\nMemAvailable: 20 kB\n";
        let reading = parse_meminfo(text).expect("parses");
        assert_eq!(reading.available, reading.total);
    }

    #[test]
    fn the_cgroup_v2_line_is_found_and_v1_lines_are_ignored() {
        assert_eq!(cgroup_v2_path("0::/\n"), Some("/"));
        assert_eq!(
            cgroup_v2_path("12:memory:/docker/abc\n0::/user.slice/app.scope\n"),
            Some("/user.slice/app.scope")
        );
        assert_eq!(cgroup_v2_path("12:memory:/docker/abc\n"), None);
        assert_eq!(cgroup_v2_path("0::relative\n"), None);
    }

    #[test]
    fn a_cgroup_limit_clamps_available_and_total() {
        let reading = MemInfo {
            available: 3_000,
            total: 4_000,
        };
        let limits = [CgroupLimit {
            max: 1_000,
            current: 400,
        }];
        assert_eq!(
            clamp_by_cgroup_limits(reading, &limits),
            MemInfo {
                available: 600,
                total: 1_000,
            }
        );
    }

    #[test]
    fn the_tightest_of_nested_limits_wins_and_overuse_reads_zero() {
        let reading = MemInfo {
            available: 3_000,
            total: 4_000,
        };
        let limits = [
            CgroupLimit {
                max: 2_000,
                current: 100,
            },
            CgroupLimit {
                max: 1_500,
                current: 1_600,
            },
        ];
        assert_eq!(
            clamp_by_cgroup_limits(reading, &limits),
            MemInfo {
                available: 0,
                total: 1_500,
            }
        );
    }

    fn write(path: &std::path::Path, text: &str) {
        crate::test_files::create_dir_all(path.parent().expect("has a parent")).expect("mkdir");
        crate::test_files::write(path, text).expect("write");
    }

    #[test]
    fn limits_are_read_from_the_own_cgroup_and_every_ancestor() {
        let root = tempfile::tempdir().expect("tempdir");
        // The root of the hierarchy has no memory.max; "max" means no limit.
        write(&root.path().join("memory.current"), "123\n");
        write(&root.path().join("user.slice/memory.max"), "max\n");
        write(&root.path().join("user.slice/memory.current"), "5\n");
        write(
            &root.path().join("user.slice/app.scope/memory.max"),
            "1000\n",
        );
        write(
            &root.path().join("user.slice/app.scope/memory.current"),
            "300\n",
        );
        let limits = read_cgroup_limits(root.path(), "/user.slice/app.scope");
        assert_eq!(
            limits,
            [CgroupLimit {
                max: 1000,
                current: 300
            }]
        );

        // A limit on the parent alone is found too.
        write(&root.path().join("user.slice/memory.max"), "800\n");
        write(&root.path().join("user.slice/memory.current"), "700\n");
        let limits = read_cgroup_limits(root.path(), "/user.slice/app.scope");
        assert_eq!(
            clamp_by_cgroup_limits(
                MemInfo {
                    available: 10_000,
                    total: 10_000
                },
                &limits
            ),
            MemInfo {
                available: 100,
                total: 800,
            }
        );
    }

    #[test]
    fn an_unreadable_current_value_counts_as_fully_used() {
        let root = tempfile::tempdir().expect("tempdir");
        write(&root.path().join("box/memory.max"), "1000\n");
        let limits = read_cgroup_limits(root.path(), "/box");
        assert_eq!(
            limits,
            [CgroupLimit {
                max: 1000,
                current: 1000
            }]
        );
    }

    /// The live reading on the CI system (Linux in the dev container): known,
    /// non-zero and `available <= total`, as the contract says.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn the_system_probe_reads_a_lower_bound_below_total_on_linux() {
        let reading = SystemMemoryProbe.read().expect("Linux has /proc/meminfo");
        assert!(reading.total > 0);
        assert!(reading.available > 0);
        assert!(reading.available <= reading.total);
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[test]
    fn the_system_probe_is_unknown_where_no_reading_is_implemented() {
        assert_eq!(SystemMemoryProbe.read(), None);
    }

    #[test]
    fn a_memory_max_that_cannot_be_read_or_parsed_counts_as_fully_used() {
        let root = tempfile::tempdir().expect("tempdir");
        // Unparseable text.
        write(&root.path().join("box/memory.max"), "garbage\n");
        let limits = read_cgroup_limits(root.path(), "/box");
        let reading = MemInfo {
            available: 10_000,
            total: 10_000,
        };
        assert_eq!(clamp_by_cgroup_limits(reading, &limits).available, 0);
        assert_eq!(clamp_by_cgroup_limits(reading, &limits).total, 10_000);
        // A memory.max that exists but is not readable as a file (a directory).
        crate::test_files::remove_file(root.path().join("box/memory.max")).expect("remove");
        crate::test_files::create_dir(root.path().join("box/memory.max")).expect("dir");
        let limits = read_cgroup_limits(root.path(), "/box");
        assert_eq!(clamp_by_cgroup_limits(reading, &limits).available, 0);
    }
}
