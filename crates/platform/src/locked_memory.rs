// SPDX-License-Identifier: AGPL-3.0-only
//! The locked-allocation port for fixed-length secret buffers (ADR 0001
//! section 2.7.1 rule 11): [`LockedBytes`] holds `N` bytes that the operating
//! system keeps in RAM and, on Linux, out of core dumps.
//!
//! Per target: unix maps one anonymous page-rounded region per buffer
//! (`memmap2::MmapMut::map_anon`, module `os`) and `mlock`s it; Linux also
//! marks it `MADV_DONTDUMP`. Every other target (the web, Windows) has no
//! locked form and takes the unlocked heap form: Windows locked pages are not
//! built, and the start gate refuses Windows before any secret exists.
//!
//! The handle is its own type, not a `Box` over the locked bytes, which the
//! allocator would free with no wipe and no unlock; it is one pointer wide
//! (the mapping's descriptor or the heap form sits behind it), so moving a
//! secret moves one pointer.
//!
//! Drop order: zero the bytes, then `munlock`, then `munmap`. A refused map,
//! lock or advice makes the whole buffer a zeroizing heap block, still wiped
//! on drop, and the process writes one fixed line to standard error, once,
//! with no byte, address, length or error text; the web prints nothing.

#[cfg(unix)]
mod os;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The one line written to standard error, once per process, when a secret
/// buffer cannot be locked (ADR 0001 section 2.7.1 rule 11).
#[cfg(not(target_family = "wasm"))]
const UNLOCKED_REPORT: &str =
    "pigeon: secret memory could not be locked on this host; secrets may reach swap\n";

/// `N` secret bytes in locked memory where the host allows it; created
/// zeroed, filled in place, zeroed again on drop.
///
/// No `Clone`, `Debug`, `Display`, `Serialize`, `Deref` or `AsRef`: the bytes
/// leave only through [`LockedBytes::bytes`] and [`LockedBytes::bytes_mut`].
pub struct LockedBytes<const N: usize> {
    storage: Box<Storage<N>>,
}

/// Where the bytes of a [`LockedBytes`] live.
enum Storage<const N: usize> {
    /// A mapping of its own, locked and, on Linux, left out of dumps.
    #[cfg(unix)]
    Locked(os::Region),
    /// The degraded form: a zeroizing block in this heap allocation.
    Unlocked(Zeroizing<[u8; N]>),
}

impl<const N: usize> LockedBytes<N> {
    /// `N` zero bytes, locked where the host allows it.
    ///
    /// Never fails: a refused lock gives the heap form and the one report
    /// line of the process.
    #[must_use]
    pub fn zeroed() -> Self {
        const { assert!(N > 0, "a secret buffer holds at least one byte") };
        #[cfg(unix)]
        if let Ok(region) = os::Region::locked(N) {
            return Self {
                storage: Box::new(Storage::Locked(region)),
            };
        }
        report_unlocked();
        Self {
            storage: Box::new(Storage::Unlocked(Zeroizing::new([0; N]))),
        }
    }

    /// Whether the bytes are in locked memory (`false` in the heap form).
    #[must_use]
    pub fn is_locked(&self) -> bool {
        match *self.storage {
            #[cfg(unix)]
            Storage::Locked(_) => true,
            Storage::Unlocked(_) => false,
        }
    }

    /// Read access to the bytes; a named borrow, so the caller decides who
    /// may see them.
    ///
    /// # Panics
    /// Never: the region of `os::Region::locked(N)` holds exactly `N` bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8; N] {
        match &*self.storage {
            #[cfg(unix)]
            Storage::Locked(region) => match region.bytes().first_chunk::<N>() {
                Some(bytes) => bytes,
                None => unreachable!("a locked region holds the bytes it was made for"),
            },
            Storage::Unlocked(block) => block,
        }
    }

    /// Write access to the bytes, to fill them in place.
    ///
    /// # Panics
    /// Never, as for [`LockedBytes::bytes`].
    #[must_use]
    pub fn bytes_mut(&mut self) -> &mut [u8; N] {
        match &mut *self.storage {
            #[cfg(unix)]
            Storage::Locked(region) => match region.bytes_mut().first_chunk_mut::<N>() {
                Some(bytes) => bytes,
                None => unreachable!("a locked region holds the bytes it was made for"),
            },
            Storage::Unlocked(block) => block,
        }
    }
}

impl<const N: usize> Drop for LockedBytes<N> {
    /// Zero the region, then unlock it; the region unmaps itself after. The
    /// heap form is zeroed, then freed.
    fn drop(&mut self) {
        match &mut *self.storage {
            #[cfg(unix)]
            Storage::Locked(region) => {
                region.bytes_mut().zeroize();
                observe_release(region.bytes());
                region.unlock();
                observe_unlocked(region.bytes());
            }
            Storage::Unlocked(block) => {
                block.zeroize();
                observe_release(&block[..]);
            }
        }
    }
}

/// The handle wipes its bytes when it is dropped (the `Drop` above).
impl<const N: usize> ZeroizeOnDrop for LockedBytes<N> {}

/// Writes [`UNLOCKED_REPORT`] the first time a buffer cannot be locked, with
/// `write_all` and the result ignored: `eprintln!` panics on a closed
/// standard error, and an allocation must not panic.
#[cfg(not(target_family = "wasm"))]
fn report_unlocked() {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicBool, Ordering};

    static REPORTED: AtomicBool = AtomicBool::new(false);
    if !REPORTED.swap(true, Ordering::SeqCst) {
        let _ignored = std::io::stderr().write_all(UNLOCKED_REPORT.as_bytes());
    }
}

/// On the web nothing is printed (ADR 0001 section 2.7.1 rule 11).
#[cfg(target_family = "wasm")]
fn report_unlocked() {}

/// Test hook: the bytes of a buffer at its release step, in both forms.
#[cfg(test)]
fn observe_release(bytes: &[u8]) {
    tests::release_hook::record(bytes);
}

/// No hook outside this crate's tests.
#[cfg(not(test))]
fn observe_release(_bytes: &[u8]) {}

/// Test hook: the kernel's lock count of a region right after its unlock,
/// before it is unmapped.
#[cfg(all(test, unix))]
fn observe_unlocked(bytes: &[u8]) {
    tests::release_hook::record_unlocked(bytes);
}

/// No hook outside this crate's tests.
#[cfg(all(not(test), unix))]
fn observe_unlocked(_bytes: &[u8]) {}

#[cfg(test)]
mod tests;
