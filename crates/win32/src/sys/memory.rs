// SPDX-License-Identifier: AGPL-3.0-only
//! `read_memory_status` on Windows: `GlobalMemoryStatusEx`.

use std::io;
use std::mem::size_of;

use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

use crate::memory::MemoryStatus;

/// One fresh reading of the physical memory: `ullAvailPhys` and `ullTotalPhys`.
///
/// The figures are the machine's. A job object or a container limit that is smaller is not
/// seen here, so the reading can overstate what this process may use (it is an upper bound
/// of the memory the process can get, not a lower one); the KDF treats it as the ADR 0002
/// section 2.5 reading and still caps its parameters.
///
/// # Errors
/// The `io::Error` of the system when `GlobalMemoryStatusEx` fails.
pub fn read_memory_status() -> io::Result<MemoryStatus> {
    let length = u32::try_from(size_of::<MEMORYSTATUSEX>())
        .map_err(|_| io::Error::other("the size of MEMORYSTATUSEX does not fit a u32"))?;
    let mut status = MEMORYSTATUSEX {
        dwLength: length,
        dwMemoryLoad: 0,
        ullTotalPhys: 0,
        ullAvailPhys: 0,
        ullTotalPageFile: 0,
        ullAvailPageFile: 0,
        ullTotalVirtual: 0,
        ullAvailVirtual: 0,
        ullAvailExtendedVirtual: 0,
    };
    // SAFETY: `status` is a live, initialised `MEMORYSTATUSEX` whose `dwLength` is set, and
    // the pointer is valid for the writes of the call.
    let read = unsafe { GlobalMemoryStatusEx(&raw mut status) };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(MemoryStatus::new(status.ullAvailPhys, status.ullTotalPhys))
}

#[cfg(test)]
mod tests {
    use super::read_memory_status;

    #[test]
    fn the_machine_reports_some_memory_and_never_more_available_than_total() {
        let status = read_memory_status().unwrap();
        assert!(status.total_bytes() > 0);
        assert!(status.available_bytes() <= status.total_bytes());
    }

    #[test]
    fn two_readings_are_two_calls() {
        let first = read_memory_status().unwrap();
        let second = read_memory_status().unwrap();
        assert_eq!(first.total_bytes(), second.total_bytes());
    }
}
