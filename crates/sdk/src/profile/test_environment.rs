// SPDX-License-Identifier: AGPL-3.0-only
//! The memory reading of the unit tests that open a profile with
//! [`super::Profile::open_or_create`] (PS-650).

use pigeon_platform::memory::{MemInfo, MemoryProbe};

/// Reports unknown memory: no advisory check and never a raise (ADR 0002
/// section 2.4 step 2 and section 2.5 step 3).
pub(super) struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_of_the_unit_tests_is_unknown() {
        assert!(UnknownMemory.read().is_none());
    }
}
