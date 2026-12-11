// SPDX-License-Identifier: AGPL-3.0-only
//! The locked-allocation port with real system calls, no mocks: tests (a) to
//! (c) of ADR 0001 section 2.7.1 rule 11, the unlock step of the drop order and
//! the dump exclusion; test (d) is the compile-fail harness
//! `tests/factor_source_seal_ui.rs`, cases `tests/ui/both/a_locked_buffer_*`.
//!
//! Each test reads the kernel's view of its buffers from `/proc/self/smaps`.
//! Run them under nextest, one process per test: in one shared process two
//! adjacent mappings with the same flags merge into one smaps entry, and the
//! report-once flag would be shared. The report test still runs its buffers
//! in a child process, because it lowers `RLIMIT_MEMLOCK` for the whole
//! process. A locked test fails, never skips, below the limit it needs.

use super::*;

/// The bytes a test writes into a buffer; a recognisable pattern.
#[cfg(target_os = "linux")]
const PATTERN: u8 = 0x5a;

/// The bytes each buffer of this thread held at its release step with the
/// kernel's `Locked:` size of its mapping at that step, and the `Locked:` size
/// of each region right after its unlock.
pub(super) mod release_hook {
    use std::cell::RefCell;

    /// One release step: the bytes, and the `Locked:` kB of the mapping that
    /// holds them (`None` where the kernel's view is not read).
    pub(in crate::locked_memory) type Release = (Vec<u8>, Option<u64>);

    thread_local! {
        static SEEN: RefCell<Vec<Release>> = const { RefCell::new(Vec::new()) };
        #[cfg(unix)]
        static UNLOCKED: RefCell<Vec<Option<u64>>> = const { RefCell::new(Vec::new()) };
    }

    /// Called by the drop of a buffer at its release step, in both forms.
    pub(in crate::locked_memory) fn record(bytes: &[u8]) {
        let locked = locked_of(bytes);
        SEEN.with(|seen| seen.borrow_mut().push((bytes.to_vec(), locked)));
    }

    /// The `Locked:` kB of the mapping that holds `bytes`.
    #[cfg(target_os = "linux")]
    fn locked_of(bytes: &[u8]) -> Option<u64> {
        super::smaps::entry_of(bytes.as_ptr() as usize).map(|(locked, _)| locked)
    }

    /// Elsewhere the kernel's view is not read.
    #[cfg(not(target_os = "linux"))]
    fn locked_of(_bytes: &[u8]) -> Option<u64> {
        None
    }

    /// The releases seen so far, oldest first; clears the record.
    #[cfg(target_os = "linux")]
    pub(in crate::locked_memory) fn take() -> Vec<Release> {
        SEEN.with(|seen| std::mem::take(&mut *seen.borrow_mut()))
    }

    /// Called by the drop of a locked buffer right after its unlock: the
    /// `Locked:` kB of the mapping that holds the region.
    #[cfg(target_os = "linux")]
    pub(in crate::locked_memory) fn record_unlocked(bytes: &[u8]) {
        let locked = locked_of(bytes);
        UNLOCKED.with(|seen| seen.borrow_mut().push(locked));
    }

    /// On the other unix targets the kernel's view is not read: `None`.
    #[cfg(all(unix, not(target_os = "linux")))]
    pub(in crate::locked_memory) fn record_unlocked(_bytes: &[u8]) {
        UNLOCKED.with(|seen| seen.borrow_mut().push(None));
    }

    /// The sizes recorded after each unlock so far, oldest first; clears them.
    #[cfg(target_os = "linux")]
    pub(in crate::locked_memory) fn take_unlocked() -> Vec<Option<u64>> {
        UNLOCKED.with(|seen| std::mem::take(&mut *seen.borrow_mut()))
    }
}

#[cfg(target_os = "linux")]
fn filled<const N: usize>() -> LockedBytes<N> {
    let mut buffer = LockedBytes::<N>::zeroed();
    buffer.bytes_mut().fill(PATTERN);
    buffer
}

#[test]
fn a_new_buffer_is_zero_and_writable_in_place() {
    let mut buffer = LockedBytes::<48>::zeroed();
    assert_eq!(buffer.bytes(), &[0; 48]);
    buffer.bytes_mut()[7] = 9;
    assert_eq!(buffer.bytes()[7], 9);
    assert_eq!(buffer.bytes()[..7], [0; 7]);
}

#[test]
fn the_handle_is_one_pointer_for_every_length() {
    // Moving a secret moves the pointer, never the bytes.
    assert_eq!(size_of::<LockedBytes<1>>(), size_of::<usize>());
    assert_eq!(size_of::<LockedBytes<4096>>(), size_of::<usize>());
}

/// Fails the calling test, with the reason, when `RLIMIT_MEMLOCK` is below
/// the `pages` it is about to lock (a limit too small must never pass as a
/// skipped test).
#[cfg(target_os = "linux")]
fn require_lockable_pages(pages: u64) {
    use rustix::process::{Resource, getrlimit};

    let needed = pages * page_size();
    if let Some(limit) = getrlimit(Resource::Memlock).current {
        assert!(
            limit >= needed,
            "RLIMIT_MEMLOCK is {limit} bytes, below the {needed} bytes ({pages} pages) this \
             test locks: raise `ulimit -l`; the locked-memory tests never skip"
        );
    }
}

/// The page size the kernel handed this process (`AT_PAGESZ`, type 6, of
/// `/proc/self/auxv`: pairs of native-endian words). Read here rather than
/// through `rustix::param`, whose feature the fuzz workspace does not build.
#[cfg(target_os = "linux")]
fn page_size() -> u64 {
    const AT_PAGESZ: usize = 6;
    const WORD: usize = size_of::<usize>();
    let auxv = std::fs::read("/proc/self/auxv").expect("own auxv");
    let (pairs, _) = auxv.as_chunks::<{ 2 * WORD }>();
    pairs
        .iter()
        .find_map(|pair| {
            let key = usize::from_ne_bytes(*pair.first_chunk::<WORD>()?);
            let value = usize::from_ne_bytes(*pair.last_chunk::<WORD>()?);
            (key == AT_PAGESZ).then_some(value)
        })
        .and_then(|page| u64::try_from(page).ok())
        .expect("the kernel hands every process its page size")
}

/// The kernel's view of the mapping that holds one address.
#[cfg(target_os = "linux")]
mod smaps {
    /// The `Locked:` size in kB and the `VmFlags:` of the `/proc/self/smaps`
    /// entry whose range holds `address`, or `None` when no mapping holds it.
    /// Found by range, not by start: adjacent mappings may show as one entry.
    pub(super) fn entry_of(address: usize) -> Option<(u64, Vec<String>)> {
        let smaps = std::fs::read_to_string("/proc/self/smaps").expect("own smaps");
        let mut inside = false;
        let mut locked = None;
        for line in smaps.lines() {
            if let Some((start, end)) = range_of(line) {
                if inside {
                    return None;
                }
                inside = (start..end).contains(&address);
            } else if inside && let Some(size) = line.strip_prefix("Locked:") {
                let kilobytes = size.trim().trim_end_matches("kB").trim();
                locked = Some(kilobytes.parse().expect("a number of kB"));
            } else if inside && let Some(flags) = line.strip_prefix("VmFlags:") {
                let flags = flags.split_whitespace().map(str::to_owned).collect();
                return Some((locked.expect("Locked: comes before VmFlags:"), flags));
            }
        }
        None
    }

    /// The start and end of an entry's header line (`7f00-7f10 rw-p ...`).
    fn range_of(line: &str) -> Option<(usize, usize)> {
        let (range, _) = line.split_once(' ')?;
        let (start, end) = range.split_once('-')?;
        Some((
            usize::from_str_radix(start, 16).ok()?,
            usize::from_str_radix(end, 16).ok()?,
        ))
    }
}

#[cfg(target_os = "linux")]
fn address_of<const N: usize>(buffer: &LockedBytes<N>) -> usize {
    buffer.bytes().as_ptr() as usize
}

/// Rule 11 test (b): the bytes are already zero when the unlock runs: at the
/// release step the bytes are zero and the region is still locked.
#[cfg(target_os = "linux")]
#[test]
fn release_hook_sees_zero_bytes_at_unlock() {
    require_lockable_pages(1);
    let buffer = filled::<32>();
    assert!(buffer.is_locked(), "the limit allows one page");
    assert_eq!(buffer.bytes(), &[PATTERN; 32]);
    drop(buffer);
    let seen = release_hook::take();
    assert_eq!(seen.len(), 1, "one release step per buffer");
    let (bytes, locked) = &seen[0];
    assert_eq!(bytes.len(), 32, "the hook sees the whole region");
    assert!(bytes.iter().all(|byte| *byte == 0), "zeroed");
    // Still locked at that step: the wipe ran before the unlock, not after.
    let locked = locked.expect("the region is mapped at its release step");
    assert!(locked > 0, "unlocked before the wipe");
}

/// Rule 11 test (a): one `munlock` must not unlock a page of another buffer.
#[cfg(target_os = "linux")]
#[test]
fn dropping_one_keeps_the_other_locked() {
    require_lockable_pages(2);
    let first = filled::<32>();
    let second = filled::<32>();
    let (first_address, second_address) = (address_of(&first), address_of(&second));
    // Control: the reader sees both mappings locked before anything is dropped.
    for address in [first_address, second_address] {
        let (locked, _) = smaps::entry_of(address).expect("the buffer is mapped");
        assert!(locked > 0, "a live buffer is locked");
    }
    drop(first);
    let (locked, _) = smaps::entry_of(second_address).expect("still mapped");
    assert!(locked > 0, "freeing one buffer unlocked the other");
    assert!(second.is_locked());
    assert!(
        smaps::entry_of(first_address).is_none(),
        "the dropped buffer is unmapped"
    );
    assert_eq!(second.bytes(), &[PATTERN; 32]);
}

/// The drop order: `munlock` runs before the region is unmapped.
#[cfg(target_os = "linux")]
#[test]
fn the_region_is_unlocked_before_it_is_freed() {
    require_lockable_pages(1);
    let buffer = filled::<32>();
    let (locked, _) = smaps::entry_of(address_of(&buffer)).expect("mapped");
    // Control: the reader sees the live buffer locked.
    assert!(locked > 0, "a live buffer is locked");
    drop(buffer);
    assert_eq!(
        release_hook::take_unlocked(),
        vec![Some(0)],
        "munlock ran before the free"
    );
}

/// A locked buffer carries `dd` (`MADV_DONTDUMP`) and `lo` (`mlock`).
#[cfg(target_os = "linux")]
#[test]
fn secret_pages_are_excluded_from_dumps() {
    require_lockable_pages(1);
    let buffer = filled::<64>();
    let (_, flags) = smaps::entry_of(address_of(&buffer)).expect("mapped");
    assert!(
        flags.iter().any(|flag| flag == "dd"),
        "MADV_DONTDUMP: {flags:?}"
    );
    assert!(flags.iter().any(|flag| flag == "lo"), "mlock: {flags:?}");
    // Control: the process's own heap is not marked, so the flag comes from
    // the advice and not from the reader.
    let heap = Box::new([PATTERN; 64]);
    let (_, heap_flags) = smaps::entry_of(heap.as_ptr() as usize).expect("heap mapped");
    assert!(
        !heap_flags.iter().any(|flag| flag == "dd"),
        "{heap_flags:?}"
    );
}

/// The variable that makes [`degraded_child`] run; it holds no secret.
#[cfg(target_os = "linux")]
const CHILD_VARIABLE: &str = "PIGEON_LOCKED_MEMORY_CHILD";

/// The child side of rule 11 test (c): does nothing unless the parent set
/// the variable, then makes three buffers with `RLIMIT_MEMLOCK` at zero.
/// Three, not two: a report that skipped the first buffer and wrote on every
/// later one would still write exactly one line for two.
#[cfg(target_os = "linux")]
#[test]
fn degraded_child() {
    use rustix::process::{Resource, Rlimit, setrlimit};

    if std::env::var(CHILD_VARIABLE).as_deref() != Ok("three-buffers") {
        return;
    }
    setrlimit(
        Resource::Memlock,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .expect("lowering a limit needs no privilege");
    let buffers = [filled::<32>(), filled::<32>(), filled::<32>()];
    assert!(
        buffers.iter().all(|buffer| !buffer.is_locked()),
        "mlock was refused"
    );
    assert_eq!(buffers[0].bytes(), &[PATTERN; 32], "the heap form works");
    drop(buffers);
    let seen = release_hook::take();
    assert_eq!(seen.len(), 3, "the release hook sees the heap form too");
    assert!(
        seen.iter()
            .flat_map(|(bytes, _)| bytes)
            .all(|byte| *byte == 0),
        "zeroed on drop"
    );
}

/// Rule 11 test (c): a refused lock still gives working buffers, wiped on
/// drop, and exactly the one fixed report line for the whole process.
#[cfg(target_os = "linux")]
#[test]
fn degraded_allocation_reports_once() {
    let output = pigeon_test_support::child_test::run_child_test(
        "locked_memory::tests::degraded_child",
        &[(CHILD_VARIABLE, "three-buffers")],
        &[],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The whole of standard error is the one line: no secret byte, address,
    // length or error text, and not a second copy.
    assert_eq!(stderr, UNLOCKED_REPORT, "one fixed line for three buffers");
}
