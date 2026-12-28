// SPDX-License-Identifier: AGPL-3.0-only
//! The dump filter of this process, `/proc/self/coredump_filter`: which kinds of
//! memory the kernel puts in a core dump. A program that this process starts
//! inherits it (ADR 0001 section 2.12).
//!
//! The path and the value are fixed here, so no caller can write another file
//! of `/proc` or widen the filter. The write needs a dumpable process: after
//! `PR_SET_DUMPABLE` 0 the kernel refuses it.

use std::io::{self, Write as _};

/// The filter of the calling process.
const OWN_FILTER: &str = "/proc/self/coredump_filter";

/// The filter that holds no kind of memory.
const NO_MEMORY: &[u8] = b"0";

/// Takes every kind of process memory out of the core dumps of this process
/// and of the programs it starts from now on.
///
/// A filter that is already empty is left as it is, so a second call succeeds
/// even when the file can no longer be written.
///
/// # Errors
/// The error of the read or of the write: no `/proc`, a kernel without core
/// dumps, or a process that is not dumpable.
pub fn exclude_own_memory() -> io::Result<()> {
    // The kernel prints the bits as hexadecimal digits.
    let filter = std::fs::read_to_string(OWN_FILTER)?;
    if u32::from_str_radix(filter.trim_end(), 16) == Ok(0) {
        return Ok(());
    }
    std::fs::OpenOptions::new()
        .write(true)
        .open(OWN_FILTER)?
        .write_all(NO_MEMORY)
}

#[cfg(test)]
mod tests {
    use pigeon_test_support::child_test::run_child_test;

    use super::{OWN_FILTER, exclude_own_memory};

    /// Makes the child side run; it holds no secret.
    const CHILD_VARIABLE: &str = "PIGEON_CORE_FILTER_CHILD";
    const EMPTY: &str = "00000000";
    const BEFORE_PREFIX: &str = "FILTER_BEFORE=";

    fn own_filter() -> String {
        let filter = std::fs::read_to_string(OWN_FILTER).expect("the filter of this process");
        filter.trim_end().to_owned()
    }

    /// The child side: it changes the filter of its process, which stays.
    #[test]
    fn excluding_child() {
        if std::env::var_os(CHILD_VARIABLE).is_none() {
            return;
        }
        println!("{BEFORE_PREFIX}{}", own_filter());
        exclude_own_memory().expect("the first call");
        assert_eq!(own_filter(), EMPTY);
        exclude_own_memory().expect("the second call");
        assert_eq!(own_filter(), EMPTY);
    }

    #[test]
    fn the_filter_is_empty_after_the_call_and_after_a_second_one() {
        let output = run_child_test(
            "core_filter::tests::excluding_child",
            &[(CHILD_VARIABLE, "1")],
            &[],
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let Some((_, before)) = stdout
            .lines()
            .find_map(|line| line.split_once(BEFORE_PREFIX))
        else {
            panic!("the child printed no filter: {stdout}");
        };
        // Control: without the call the filter holds some kind of memory.
        if before == EMPTY {
            eprintln!("note: control skipped, the filter is already empty on this system");
        }
    }
}
