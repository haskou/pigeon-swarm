//! Pigeon Swarm patch: a global allocator that wipes every block before it goes back.
//!
//! Text the window shows and text typed into a field pass through buffers this process frees
//! without a wipe: the text nodes of the `VirtualDom`, the copy of each edit batch that `wry`
//! drops after it built the response, the blocks `wry` frees while it reads a request body as a
//! stream (`reserve` in a loop), the growth copies of the exported edit memory, and so on. A
//! freed block keeps its bytes until it is handed out again, and its page can reach swap or a
//! hibernation image (threat model section 2.2). The client declares this allocator for its
//! binary, so every Rust allocation of the process, in every crate, is wiped when it is freed:
//!
//! - `dealloc` zeroes the whole block, then frees it.
//! - `realloc` never resizes in place: it takes a new block, copies, zeroes the old block and
//!   frees it. An in-place shrink would leave the old tail behind, an in-place move would leave
//!   the old block.
//! - The zeroing goes through `zeroize`, whose volatile writes the compiler may not drop as dead
//!   stores before the free.
//!
//! What it does not reach: blocks that are still live (a text node while it is on screen), and
//! memory that is not a Rust allocation (Foundation objects of the system webview: see
//! `malloc_scribble`).

use std::alloc::{GlobalAlloc, Layout, System};
use zeroize::Zeroize;

/// A [`GlobalAlloc`] that zeroes every block before it gives it back to `inner`.
///
/// Declare it once for a binary: `#[global_allocator] static ALLOCATOR: WipeOnFree =
/// WipeOnFree::system();`
#[derive(Debug, Default)]
pub struct WipeOnFree<A = System> {
    inner: A,
}

impl WipeOnFree<System> {
    /// The allocator over the allocator of the system.
    pub const fn system() -> Self {
        Self { inner: System }
    }
}

impl<A> WipeOnFree<A> {
    /// The allocator over `inner`, which gets back only zeroed blocks.
    pub const fn new(inner: A) -> Self {
        Self { inner }
    }
}

/// Zeroes `len` bytes at `ptr`.
///
/// # Safety
/// `ptr` is valid for writes of `len` bytes.
unsafe fn wipe(ptr: *mut u8, len: usize) {
    if len != 0 {
        // SAFETY: the caller hands a live block of `len` bytes.
        unsafe { std::slice::from_raw_parts_mut(ptr, len) }.zeroize();
    }
}

// SAFETY: every block comes from `inner` with the layout it is given back with; `realloc`
// returns a fresh block of `inner` that holds the old contents up to the smaller size.
unsafe impl<A: GlobalAlloc> GlobalAlloc for WipeOnFree<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        unsafe { self.inner.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        unsafe { self.inner.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` is a live block of `layout.size()` bytes until `inner` takes it back.
        unsafe {
            wipe(ptr, layout.size());
            self.inner.dealloc(ptr, layout);
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees `new_size`, rounded up to the alignment, does not
        // overflow `isize`, so the layout is valid.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: `new_layout` has a non-zero size, as the caller guarantees for `new_size`.
        let new_ptr = unsafe { self.inner.alloc(new_layout) };
        if !new_ptr.is_null() {
            // SAFETY: both blocks are live and distinct; the old one is wiped before it is freed.
            unsafe {
                std::ptr::copy_nonoverlapping(ptr, new_ptr, layout.size().min(new_size));
                wipe(ptr, layout.size());
                self.inner.dealloc(ptr, layout);
            }
        }
        // On failure the old block stays as it was, as `realloc` requires.
        new_ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The planted text: none of its bytes is zero.
    const PLANTED: &[u8] = b"PLANTED SEED abcd efgh ijkl mnop";

    /// An allocator over the system that counts the blocks it got back with a non-zero byte.
    /// It reads each block before it frees it, so no test reads freed memory.
    struct Recorder {
        freed: AtomicUsize,
        dirty: AtomicUsize,
    }

    impl Recorder {
        const fn new() -> Self {
            Self {
                freed: AtomicUsize::new(0),
                dirty: AtomicUsize::new(0),
            }
        }
    }

    unsafe impl GlobalAlloc for Recorder {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            self.freed.fetch_add(1, Ordering::SeqCst);
            if block.iter().any(|byte| *byte != 0) {
                self.dirty.fetch_add(1, Ordering::SeqCst);
            }
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    /// Allocates a block through `allocator` and writes the planted text into it.
    unsafe fn planted(allocator: &impl GlobalAlloc, layout: Layout) -> *mut u8 {
        let ptr = unsafe { allocator.alloc(layout) };
        assert!(!ptr.is_null());
        unsafe { std::ptr::copy_nonoverlapping(PLANTED.as_ptr(), ptr, PLANTED.len()) };
        ptr
    }

    #[test]
    fn the_recorder_sees_a_block_freed_with_its_text() {
        // Positive control: without the wipe the freed block still holds the planted text.
        let recorder = Recorder::new();
        let layout = Layout::from_size_align(PLANTED.len(), 1).unwrap();
        unsafe {
            let ptr = planted(&recorder, layout);
            recorder.dealloc(ptr, layout);
        }
        assert_eq!(recorder.freed.load(Ordering::SeqCst), 1);
        assert_eq!(recorder.dirty.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_freed_block_is_zeroed_before_it_goes_back() {
        let allocator = WipeOnFree::new(Recorder::new());
        for size in [PLANTED.len(), 4096, 64 * 1024] {
            let layout = Layout::from_size_align(size, 8).unwrap();
            unsafe {
                let ptr = planted(&allocator, layout);
                allocator.dealloc(ptr, layout);
            }
        }
        assert_eq!(allocator.inner.freed.load(Ordering::SeqCst), 3);
        assert_eq!(allocator.inner.dirty.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn growing_and_shrinking_move_the_text_and_zero_the_old_block() {
        let allocator = WipeOnFree::new(Recorder::new());
        let layout = Layout::from_size_align(PLANTED.len(), 1).unwrap();
        unsafe {
            let first = planted(&allocator, layout);
            let grown = allocator.realloc(first, layout, 4096);
            assert!(!grown.is_null());
            assert_eq!(std::slice::from_raw_parts(grown, PLANTED.len()), PLANTED);
            let grown_layout = Layout::from_size_align(4096, 1).unwrap();
            // A shrink keeps the head and must not leave the old tail behind.
            let shrunk = allocator.realloc(grown, grown_layout, 8);
            assert_eq!(std::slice::from_raw_parts(shrunk, 8), &PLANTED[..8]);
            allocator.dealloc(shrunk, Layout::from_size_align(8, 1).unwrap());
        }
        // The first block and the grown block were given back after the moves, both zeroed.
        assert_eq!(allocator.inner.freed.load(Ordering::SeqCst), 3);
        assert_eq!(allocator.inner.dirty.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_vec_that_grows_leaves_no_freed_copy_of_its_text() {
        // The pattern of `wry` reading a body stream and of `collect` on the edit memory.
        let allocator = WipeOnFree::new(Recorder::new());
        unsafe {
            let mut layout = Layout::from_size_align(16, 1).unwrap();
            let mut ptr = planted(
                &allocator,
                Layout::from_size_align(PLANTED.len(), 1).unwrap(),
            );
            allocator.dealloc(ptr, Layout::from_size_align(PLANTED.len(), 1).unwrap());
            ptr = allocator.alloc(layout);
            std::ptr::copy_nonoverlapping(PLANTED.as_ptr(), ptr, 16);
            for size in [128, 256, 384, 512, 1024] {
                ptr = allocator.realloc(ptr, layout, size);
                layout = Layout::from_size_align(size, 1).unwrap();
            }
            allocator.dealloc(ptr, layout);
        }
        assert_eq!(allocator.inner.freed.load(Ordering::SeqCst), 7);
        assert_eq!(allocator.inner.dirty.load(Ordering::SeqCst), 0);
    }
}
