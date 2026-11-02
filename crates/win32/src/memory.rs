// SPDX-License-Identifier: AGPL-3.0-only
//! The memory probe of Windows: the physical memory that is free now and in total
//! (`GlobalMemoryStatusEx`, ADR 0002 sections 2.4 and 2.5).
//!
//! The password KDF reads the figures twice per unlock and raises its parameters only when
//! they say there is room, so a wrong reading is worse than a missing one. The Windows
//! half therefore returns an error when the system call fails, and the typed value cannot
//! hold an `available` figure above `total`.

/// One reading of the physical memory, in bytes. Not a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryStatus {
    available_bytes: u64,
    total_bytes: u64,
}

impl MemoryStatus {
    /// Builds a reading. `available_bytes` is clamped to `total_bytes`: the system reports
    /// the two figures in separate fields, and a value above the total would let the KDF
    /// pick parameters for memory that does not exist.
    #[must_use]
    pub fn new(available_bytes: u64, total_bytes: u64) -> Self {
        Self {
            available_bytes: available_bytes.min(total_bytes),
            total_bytes,
        }
    }

    /// The physical memory that can be used now without paging (`ullAvailPhys`).
    #[must_use]
    pub fn available_bytes(self) -> u64 {
        self.available_bytes
    }

    /// The physical memory installed (`ullTotalPhys`).
    #[must_use]
    pub fn total_bytes(self) -> u64 {
        self.total_bytes
    }
}

#[cfg(windows)]
pub use crate::sys::memory::read_memory_status;

#[cfg(test)]
mod tests {
    use super::MemoryStatus;

    #[test]
    fn a_reading_keeps_the_two_figures() {
        let status = MemoryStatus::new(3, 8);
        assert_eq!((status.available_bytes(), status.total_bytes()), (3, 8));
    }

    #[test]
    fn available_is_never_reported_above_total() {
        let status = MemoryStatus::new(9, 8);
        assert_eq!(status.available_bytes(), 8);
        assert_eq!(status.total_bytes(), 8);
    }

    #[test]
    fn zero_available_stays_zero() {
        assert_eq!(MemoryStatus::new(0, 8).available_bytes(), 0);
    }
}
