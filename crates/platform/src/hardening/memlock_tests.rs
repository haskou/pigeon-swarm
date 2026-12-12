// SPDX-License-Identifier: AGPL-3.0-only
//! `harden_process` raises the soft `RLIMIT_MEMLOCK` to the hard limit. The
//! child runs in its own process: it lowers a limit and changes the core-dump
//! state of the whole process.

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

use super::{Hardening, harden_process};

/// The variable that makes [`lowered_soft_limit_child`] run; it holds no
/// secret.
const CHILD_VARIABLE: &str = "PIGEON_MEMLOCK_RAISE_CHILD";

/// The child side: does nothing unless the parent set the variable, then
/// lowers the soft limit below the hard one, checks that the lowering took
/// (the control), and checks that `harden_process` brings it back to the hard
/// limit.
#[test]
fn lowered_soft_limit_child() {
    if std::env::var(CHILD_VARIABLE).as_deref() != Ok("lowered") {
        return;
    }
    let hard = getrlimit(Resource::Memlock).maximum;
    assert_ne!(
        hard,
        Some(0),
        "the hard RLIMIT_MEMLOCK is 0 here, so no soft limit can sit below it: \
         raise `ulimit -l`; this test never skips"
    );
    setrlimit(
        Resource::Memlock,
        Rlimit {
            current: Some(0),
            maximum: hard,
        },
    )
    .expect("lowering a soft limit needs no privilege");
    assert_eq!(
        getrlimit(Resource::Memlock).current,
        Some(0),
        "control: the reader sees the lowered soft limit"
    );
    assert_eq!(
        harden_process().expect("harden_process"),
        Hardening::CoreDumpsDisabled
    );
    let limit = getrlimit(Resource::Memlock);
    assert_eq!(
        limit.current, hard,
        "the soft limit is raised to the hard one"
    );
    assert_eq!(limit.maximum, hard, "the hard limit is unchanged");
}

/// A process whose soft `RLIMIT_MEMLOCK` sits below its hard limit has it
/// raised to the hard limit by `harden_process`.
#[test]
fn harden_process_raises_the_soft_memory_lock_limit() {
    pigeon_test_support::child_test::run_child_test(
        "hardening::memlock_tests::lowered_soft_limit_child",
        &[(CHILD_VARIABLE, "lowered")],
        &[],
    );
}
