// SPDX-License-Identifier: AGPL-3.0-only
//! The region of one locked buffer on unix: an anonymous mapping of its own,
//! through the safe functions of `memmap2` (`map_anon`, `lock`, `unlock`,
//! `advise`); freeing is the mapping's own `Drop` (`munmap`). The region of
//! `locked(len)` holds exactly `len` bytes. Other targets have no region: the
//! parent module gives them the heap form only.

use std::io;

use memmap2::MmapMut;

/// One page-rounded anonymous mapping (`mmap(MAP_PRIVATE | MAP_ANON)`).
pub(super) struct Region(MmapMut);

impl Region {
    /// A fresh mapping of `len` zero bytes, locked with `mlock` and, on
    /// Linux, marked `MADV_DONTDUMP`. A refused map, lock or advice refuses
    /// the whole region (the mapping is unmapped again), so a locked buffer is
    /// always one that a dump leaves out.
    pub(super) fn locked(len: usize) -> io::Result<Self> {
        let map = MmapMut::map_anon(len)?;
        map.lock()?;
        #[cfg(target_os = "linux")]
        map.advise(memmap2::Advice::DontDump)?;
        Ok(Self(map))
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// `munlock` of the mapping. A refusal is ignored: the mapping is
    /// unmapped right after, which ends the lock.
    pub(super) fn unlock(&self) {
        let _ignored = self.0.unlock();
    }
}
