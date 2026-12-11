// SPDX-License-Identifier: AGPL-3.0-only
//! Test support: a closure run on a thread whose operating system refuses a
//! call, so a test can watch a real process fail to disable core dumps
//! ([`run_with_core_limit_denied`]) or meet a broken random generator
//! ([`run_with_generator_failing`]).
//!
//! On Linux a dedicated scoped thread installs a seccomp filter (`seccompiler`).
//! The core-limit filter answers `EPERM` to `prlimit64` and `setrlimit` when
//! the resource is `RLIMIT_CORE`; the generator filter answers `EIO` to every
//! `getrandom`. Both allow every other call. The filter belongs to that thread
//! and dies with it: it is never applied to the calling thread or to the other
//! threads of the process. A child the closure starts inherits it, and cannot
//! remove it. Compiled only with the `test-support` feature and in this crate's
//! own tests. The contract and the errors: ADR 0004 decision 1.

/// Why a `run_with_*` function could not run the closure: the caller says so and skips.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unavailable {
    /// Seccomp filters exist on Linux only.
    #[error("seccomp filters exist on Linux only")]
    NotLinux,
    /// `seccompiler` has no filter for this architecture.
    #[error("seccompiler has no seccomp filter for the architecture {0}")]
    UnsupportedArchitecture(String),
}

/// What the filter of a run refuses.
#[derive(Debug, Clone, Copy)]
enum Denial {
    /// Every change of `RLIMIT_CORE`.
    CoreLimit,
    /// Every read of the operating-system generator.
    Generator,
}

/// Runs `body` on a dedicated thread where changing `RLIMIT_CORE` fails.
/// # Errors
/// [`Unavailable`] off Linux or on an architecture `seccompiler` lacks.
/// # Panics
/// On Linux, when the filter is not built or installed (never a skip).
pub fn run_with_core_limit_denied<T: Send>(
    body: impl FnOnce() -> T + Send,
) -> Result<T, Unavailable> {
    run_denying(Denial::CoreLimit, body)
}

/// Runs `body` on a dedicated thread where every `getrandom` call fails with
/// `EIO`: the failing mode of a broken generator. `EIO` and not `EPERM` or
/// `ENOSYS`, which `getrandom` and `std` answer with a `/dev/urandom` fallback.
/// # Errors
/// [`Unavailable`] off Linux or on an architecture `seccompiler` lacks.
/// # Panics
/// On Linux, when the filter is not built or installed (never a skip).
pub fn run_with_generator_failing<T: Send>(
    body: impl FnOnce() -> T + Send,
) -> Result<T, Unavailable> {
    run_denying(Denial::Generator, body)
}

fn run_denying<T: Send>(denial: Denial, body: impl FnOnce() -> T + Send) -> Result<T, Unavailable> {
    #[cfg(target_os = "linux")]
    {
        linux::run(denial, body)
    }
    #[cfg(not(target_os = "linux"))]
    {
        drop((denial, body));
        Err(Unavailable::NotLinux)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;

    use nix::libc;
    use seccompiler::{
        BackendError, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
        SeccompFilter, SeccompRule, TargetArch,
    };

    use super::{Denial, Unavailable};

    /// The Linux half of the `run_with_*` functions: the scoped thread and its filter.
    pub(super) fn run<T: Send>(
        denial: Denial,
        body: impl FnOnce() -> T + Send,
    ) -> Result<T, Unavailable> {
        let architecture = target_architecture(std::env::consts::ARCH)?;
        let program = program(denial, architecture)
            .unwrap_or_else(|error| panic!("the {denial:?} filter was not built: {error}"));
        let outcome = std::thread::scope(|scope| {
            scope
                .spawn(|| seccompiler::apply_filter(&program).map(|()| body()))
                .join()
                .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
        });
        Ok(outcome
            .unwrap_or_else(|error| panic!("the {denial:?} filter was not installed: {error}")))
    }

    /// The `seccompiler` name of an architecture, or why there is none.
    #[inline(never)]
    pub(super) fn target_architecture(architecture: &str) -> Result<TargetArch, Unavailable> {
        TargetArch::try_from(architecture)
            .map_err(|_| Unavailable::UnsupportedArchitecture(architecture.to_owned()))
    }

    #[inline(never)]
    fn program(denial: Denial, architecture: TargetArch) -> Result<BpfProgram, BackendError> {
        BpfProgram::try_from(match denial {
            Denial::CoreLimit => core_limit_filter(architecture)?,
            Denial::Generator => generator_filter(architecture)?,
        })
    }

    /// `EIO` for every `getrandom`, whatever its arguments (an empty rule list matches
    /// unconditionally); every other call is allowed.
    pub(super) fn generator_filter(
        architecture: TargetArch,
    ) -> Result<SeccompFilter, BackendError> {
        SeccompFilter::new(
            BTreeMap::from([(libc::SYS_getrandom, Vec::new())]),
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EIO.cast_unsigned()),
            architecture,
        )
    }

    /// `EPERM` for the two calls that set a limit when the resource is `RLIMIT_CORE`; every
    /// other call, and every other resource, is allowed.
    ///
    /// `prlimit64(pid, resource, ..)` carries the resource in its second argument and
    /// `setrlimit(resource, ..)` in its first. The comparison covers the 32 bits the kernel
    /// reads (`unsigned int`), so the upper half of the register cannot dodge it.
    pub(super) fn core_limit_filter(
        architecture: TargetArch,
    ) -> Result<SeccompFilter, BackendError> {
        SeccompFilter::new(
            BTreeMap::from([
                (libc::SYS_prlimit64, vec![resource_is_core(1)?]),
                (libc::SYS_setrlimit, vec![resource_is_core(0)?]),
            ]),
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM.cast_unsigned()),
            architecture,
        )
    }

    fn resource_is_core(argument_index: u8) -> Result<SeccompRule, BackendError> {
        SeccompRule::new(vec![SeccompCondition::new(
            argument_index,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            i64::from(libc::RLIMIT_CORE).cast_unsigned(),
        )?])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unavailable_reasons_name_their_cause() {
        assert_eq!(
            Unavailable::NotLinux.to_string(),
            "seccomp filters exist on Linux only"
        );
        assert_eq!(
            Unavailable::UnsupportedArchitecture("mips".to_owned()).to_string(),
            "seccompiler has no seccomp filter for the architecture mips"
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn off_linux_the_closure_does_not_run() {
        let outcome = run_with_core_limit_denied(|| panic!("the closure must not run"));
        assert_eq!(outcome, Err(Unavailable::NotLinux));
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod linux_tests {
    use std::{
        collections::BTreeMap,
        panic::{AssertUnwindSafe, catch_unwind},
        thread,
    };

    use nix::libc;
    use rustix::{
        io::Errno,
        process::{Resource, Rlimit, getrlimit, setrlimit},
    };
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };

    use super::{Unavailable, linux, run_with_core_limit_denied};

    /// `RLIMIT_CORE` of `linux/resource.h`, the same on every architecture.
    const RLIMIT_CORE: u64 = 4;

    fn host_architecture() -> TargetArch {
        linux::target_architecture(std::env::consts::ARCH)
            .expect("the tests run on an architecture seccompiler knows")
    }

    /// Sets `resource` to the value it has, so no test changes the state of the process.
    fn set_to_current_value(resource: Resource, current: Rlimit) -> Result<(), Errno> {
        setrlimit(resource, current)
    }

    fn rule_on_argument(index: u8) -> Vec<SeccompRule> {
        let resource_is_core = SeccompCondition::new(
            index,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            RLIMIT_CORE,
        )
        .expect("an argument index below six");
        vec![SeccompRule::new(vec![resource_is_core]).expect("one condition")]
    }

    #[test]
    fn the_filter_answers_eperm_to_the_core_limit_of_both_calls_and_allows_the_rest() {
        let expected = SeccompFilter::new(
            BTreeMap::from([
                (libc::SYS_prlimit64, rule_on_argument(1)),
                (libc::SYS_setrlimit, rule_on_argument(0)),
            ]),
            SeccompAction::Allow,
            SeccompAction::Errno(1),
            host_architecture(),
        )
        .expect("two different actions");

        assert_eq!(
            linux::core_limit_filter(host_architecture()).expect("the filter builds"),
            expected
        );
    }

    #[test]
    fn the_generator_filter_answers_eio_to_every_getrandom_and_allows_the_rest() {
        let expected = SeccompFilter::new(
            BTreeMap::from([(libc::SYS_getrandom, Vec::new())]),
            SeccompAction::Allow,
            SeccompAction::Errno(5),
            host_architecture(),
        )
        .expect("two different actions");

        assert_eq!(
            linux::generator_filter(host_architecture()).expect("the filter builds"),
            expected
        );
    }

    #[test]
    fn on_the_filtered_thread_the_core_limit_is_refused_and_the_stack_limit_is_not() {
        let core = getrlimit(Resource::Core);
        let stack = getrlimit(Resource::Stack);

        let (core_result, stack_result) = run_with_core_limit_denied(|| {
            (
                set_to_current_value(Resource::Core, core),
                set_to_current_value(Resource::Stack, stack),
            )
        })
        .expect("Linux on a known architecture");

        assert_eq!(core_result, Err(Errno::PERM));
        assert_eq!(stack_result, Ok(()));
    }

    #[test]
    fn without_the_filter_the_same_core_limit_call_succeeds() {
        let core = getrlimit(Resource::Core);

        let result = thread::scope(|scope| {
            scope
                .spawn(|| set_to_current_value(Resource::Core, core))
                .join()
                .expect("the thread does not panic")
        });

        assert_eq!(result, Ok(()));
    }

    #[test]
    fn the_closure_runs_on_its_own_thread_and_the_calling_thread_stays_unfiltered() {
        let caller = thread::current().id();
        let core = getrlimit(Resource::Core);

        let worker = run_with_core_limit_denied(|| thread::current().id())
            .expect("Linux on a known architecture");

        assert_ne!(worker, caller);
        assert_eq!(set_to_current_value(Resource::Core, core), Ok(()));
    }

    #[test]
    fn a_panic_of_the_closure_reaches_the_caller() {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let _ = run_with_core_limit_denied(|| panic!("the closure failed"));
        }));

        let payload = outcome.expect_err("the panic of the closure is not swallowed");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"the closure failed"));
    }

    #[test]
    fn a_known_architecture_maps_and_an_unknown_one_is_unavailable() {
        assert_eq!(linux::target_architecture("x86_64"), Ok(TargetArch::x86_64));
        assert_eq!(
            linux::target_architecture("mips"),
            Err(Unavailable::UnsupportedArchitecture("mips".to_owned()))
        );
    }
}
