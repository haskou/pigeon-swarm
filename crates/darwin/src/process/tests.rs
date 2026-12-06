// SPDX-License-Identifier: AGPL-3.0-only
//! The numbers, portable; the process-wide calls of macOS run only in children of this test
//! binary (the role is chosen by [`on_macos::CHILD_ROLE`]), so the test process itself keeps
//! its own signal handlers, its guard exceptions and a debugger.

use super::*;

#[test]
fn the_exit_status_of_a_signal_is_128_plus_its_number() {
    assert_eq!(exit_status_for(6), 134);
    assert_eq!(exit_status_for(11), 139);
    assert_eq!(GUARD_EXIT_STATUS, exit_status_for(9));
}

/// The list of `signal(3)` of macOS whose default action is "create core image", in its order.
#[test]
fn the_fatal_signals_are_those_that_create_a_core_image() {
    assert_eq!(FATAL_SIGNALS, [3, 4, 5, 6, 7, 8, 10, 11, 12]);
}

/// A failed install leaves the latch failed: a later call is refused and never runs the install
/// again, so "installed" is never claimed for a port that is not there (a retry after a failed
/// install once got the answer of an installed port).
#[test]
fn a_failed_install_is_never_reported_as_installed_later() {
    let latch = InstallOnce::new();
    let first = latch.run(|| Err(std::io::Error::other("refused by the test")));
    assert!(first.is_err(), "the failure of the install is its answer");
    let mut ran_again = false;
    let second = latch.run(|| {
        ran_again = true;
        Ok(())
    });
    assert!(
        second.is_err(),
        "a call after a failed install must not pass"
    );
    assert!(!ran_again, "a failed install is not run a second time");
}

/// An install that succeeded passes again without a second install (the hardening is
/// idempotent).
#[test]
fn an_install_that_succeeded_passes_again_without_running_twice() {
    let latch = InstallOnce::new();
    let mut runs = 0;
    latch
        .run(|| {
            runs += 1;
            Ok(())
        })
        .expect("first install");
    latch
        .run(|| {
            runs += 1;
            Ok(())
        })
        .expect("installed earlier");
    assert_eq!(runs, 1, "the install runs once");
}

/// A caller that finds the install still running is refused: the port is not there yet.
#[test]
fn a_caller_that_finds_the_install_running_is_refused() {
    let latch = InstallOnce::new();
    let mut inner = None;
    latch
        .run(|| {
            inner = Some(latch.run(|| Ok(())));
            Ok(())
        })
        .expect("the outer install");
    assert!(
        inner.expect("the inner call ran").is_err(),
        "an install in progress is not installed"
    );
}

#[cfg(target_os = "macos")]
pub(crate) mod on_macos {
    use super::super::{
        FATAL_SIGNALS, GUARD_EXIT_STATUS, deny_debugger_attach, exit_on_fatal_signals,
        exit_on_guard_exceptions,
    };
    use crate::test_support;
    use std::io::{BufRead as _, BufReader, Read as _};
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Child, Command, ExitStatus, Stdio};

    /// The variable that makes a run of this binary a child with one role.
    pub(crate) const CHILD_ROLE: &str = "PIGEON_DARWIN_TEST_CHILD";
    /// The variable that names the process the attacher child attaches to.
    const ATTACH_TO: &str = "PIGEON_DARWIN_TEST_ATTACH_TO";
    const CHILD_TEST: &str = "process::tests::on_macos::child_plays_its_role";

    /// The guard port takes `EXC_GUARD` alone (`1 << 12`): a wider mask (`EXC_CRASH`, the corpse
    /// notification) would take exceptions the system must keep, and no child can tell the two
    /// apart, so the mask is pinned here.
    #[test]
    fn the_guard_port_takes_only_the_guard_exception() {
        assert_eq!(crate::sys::mach::EXC_MASK_GUARD, 1 << 12);
    }

    /// Only `KERN_SUCCESS` (0) passes; any other return of a Mach call is an error naming it,
    /// so a failed install of the guard port is never taken as installed.
    #[test]
    fn only_kern_success_passes_a_mach_call() {
        crate::sys::mach::checked(0, "call").expect("KERN_SUCCESS");
        for status in [1, 4, 5, 15, -1] {
            let error = crate::sys::mach::checked(status, "call").expect_err("a failure");
            assert_eq!(error.to_string(), format!("call failed with {status}"));
        }
    }

    #[test]
    fn the_fatal_signals_carry_the_numbers_of_the_system() {
        assert_eq!(
            FATAL_SIGNALS,
            [
                libc::SIGQUIT,
                libc::SIGILL,
                libc::SIGTRAP,
                libc::SIGABRT,
                libc::SIGEMT,
                libc::SIGFPE,
                libc::SIGBUS,
                libc::SIGSEGV,
                libc::SIGSYS,
            ]
        );
    }

    /// The body of every child. Outside a child it does nothing.
    #[test]
    fn child_plays_its_role() {
        let Some(role) = std::env::var_os(CHILD_ROLE) else {
            return;
        };
        match role.to_str().expect("a role") {
            "abort" => {
                exit_on_fatal_signals().expect("handlers");
                std::process::abort();
            }
            "deny-and-wait" => {
                deny_debugger_attach().expect("deny");
                wait_for_the_parent();
            }
            "plain-and-wait" => wait_for_the_parent(),
            "attach" => {
                exit_on_fatal_signals().expect("handlers");
                let pid: u32 = std::env::var(ATTACH_TO)
                    .expect("a pid")
                    .parse()
                    .expect("a number");
                let attached = test_support::try_attach(pid);
                println!(
                    "ATTACH={:?}",
                    attached.map_err(|error| error.raw_os_error())
                );
                // The kernel posts the `SIGSEGV` of a refused attach to the process, not to
                // the calling thread: give its delivery time before the normal exit.
                std::thread::sleep(std::time::Duration::from_secs(2));
                std::process::exit(0);
            }
            "guard" => {
                exit_on_guard_exceptions().expect("guard port");
                test_support::violate_a_port_guard();
                // The listener ends the process; a process still here after a while failed.
                std::thread::sleep(std::time::Duration::from_secs(10));
                std::process::exit(3);
            }
            "guard-twice" => {
                exit_on_guard_exceptions().expect("first");
                let second = exit_on_guard_exceptions();
                println!("SECOND={second:?}");
                // The one port of the first install still takes the violation.
                test_support::violate_a_port_guard();
                std::thread::sleep(std::time::Duration::from_secs(10));
                std::process::exit(3);
            }
            other => panic!("unknown role {other}"),
        }
    }

    /// Prints the ready line, then blocks until the parent closes standard input.
    fn wait_for_the_parent() {
        println!("READY");
        let mut rest = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut rest);
    }

    fn child(role: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().expect("test binary"));
        command
            .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
            .env(CHILD_ROLE, role);
        command
    }

    fn run(role: &str) -> (ExitStatus, String) {
        output_within(child(role))
    }

    /// The status and the standard output of `command`, which must end within 30 seconds: a
    /// child that hangs (a guard exception nobody answers) is killed and the test fails, it never
    /// hangs the run.
    fn output_within(mut command: Command) -> (ExitStatus, String) {
        let mut child = command
            .stdout(Stdio::piped())
            .spawn()
            .expect("start the child");
        let mut stdout = child.stdout.take().expect("stdout");
        let reader = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = stdout.read_to_string(&mut text);
            text
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().expect("wait for the child") {
                break status;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child did not end within 30 seconds");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        (status, reader.join().expect("the reader"))
    }

    /// Starts a waiting target and returns it once it printed its ready line.
    fn waiting_target(role: &str) -> Child {
        let mut target = child(role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start the target");
        let stdout = target.stdout.take().expect("stdout");
        let mut lines = BufReader::new(stdout).lines();
        let ready = lines
            .by_ref()
            .map_while(Result::ok)
            .any(|line| line.contains("READY"));
        assert!(ready, "the target printed no ready line");
        // The rest is drained, so the target never writes into a closed pipe.
        std::thread::spawn(move || lines.for_each(drop));
        target
    }

    /// The status and the printed answer of an attacher child that tried to attach to
    /// `target`.
    fn attacher_against(target: &Child) -> (ExitStatus, String) {
        let mut attacher = child("attach");
        attacher.env(ATTACH_TO, target.id().to_string());
        output_within(attacher)
    }

    fn end(mut target: Child) {
        drop(target.stdin.take());
        let _ = target.wait();
    }

    #[test]
    fn a_fatal_signal_ends_the_process_with_an_exit_status_and_no_crash() {
        let (status, _) = run("abort");
        assert_eq!(status.code(), Some(134), "{status:?}");
        assert_eq!(
            status.signal(),
            None,
            "not killed by the signal: {status:?}"
        );
    }

    /// The attacher of a denying process is refused with `EBUSY` and killed by `SIGSEGV` (its
    /// handler turns that into 139); the attacher of the same target without the denial is
    /// neither (the control: refused with `EPERM` for want of the debugging entitlement, or
    /// attached).
    #[test]
    fn an_attacher_of_a_denying_process_is_killed() {
        let plain = waiting_target("plain-and-wait");
        let (control, control_answer) = attacher_against(&plain);
        end(plain);
        assert_eq!(
            control.code(),
            Some(0),
            "control: {control:?} {control_answer}"
        );
        assert!(
            control_answer.contains("ATTACH=Err(Some(1))") || control_answer.contains("ATTACH=Ok"),
            "control: {control_answer}"
        );

        let denying = waiting_target("deny-and-wait");
        let (attacher, answer) = attacher_against(&denying);
        end(denying);
        assert_eq!(attacher.code(), Some(139), "{attacher:?} {answer}");
    }

    /// A guard violation ends the process through the port's own thread, with the fixed status
    /// and not by the kernel's kill (which shows as a signal).
    #[test]
    fn a_guard_exception_ends_the_process_through_the_port() {
        let (status, _) = run("guard");
        assert_eq!(status.code(), Some(GUARD_EXIT_STATUS), "{status:?}");
        assert_eq!(status.signal(), None, "not the kernel's kill: {status:?}");
    }

    /// A second install in the same process passes (the port of the first is there) and adds
    /// no second port: the violation after it still ends the process through the first one.
    #[test]
    fn the_guard_port_is_installed_once_per_process() {
        let (status, stdout) = run("guard-twice");
        assert!(stdout.contains("SECOND=Ok(())"), "{stdout}");
        assert_eq!(
            status.code(),
            Some(GUARD_EXIT_STATUS),
            "{status:?} {stdout}"
        );
        assert_eq!(status.signal(), None, "not the kernel's kill: {status:?}");
    }
}
