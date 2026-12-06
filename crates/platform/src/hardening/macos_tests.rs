// SPDX-License-Identifier: AGPL-3.0-only
//! The macOS hardening, run for real in children of this test binary, so the test process keeps
//! its own signal handlers, guard exceptions and debugger. The hardening needs a binary signed
//! with the hardened runtime: each test signs a copy of this test binary itself (`/usr/bin/codesign
//! --force -s - -o runtime`, ad hoc, no identity, no dialog). The body `disable_core_dumps` is
//! called directly, so these run with the target gate closed. Every child that can crash installs
//! the fatal-signal exit first, so no test writes a crash report.

#![cfg(target_os = "macos")]

use std::io::{BufRead as _, BufReader, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

use rustix::process::{Resource, getrlimit};

use super::{HardenError, Hardening, disable_core_dumps};

/// The variable that makes a run of this binary a child with one role.
const CHILD_ROLE: &str = "PIGEON_PLATFORM_HARDEN_CHILD";
/// The variable that names the process the attacher child attaches to.
const ATTACH_TO: &str = "PIGEON_PLATFORM_HARDEN_ATTACH_TO";
const CHILD_TEST: &str = "hardening::macos_tests::child_plays_its_role";

fn core_limit() -> (Option<u64>, Option<u64>) {
    let limit = getrlimit(Resource::Core);
    (limit.current, limit.maximum)
}

/// The body of every child. Outside a child it does nothing.
#[test]
fn child_plays_its_role() {
    let Some(role) = std::env::var_os(CHILD_ROLE) else {
        return;
    };
    match role.to_str().expect("a role") {
        "harden" => {
            let before = core_limit();
            let first = disable_core_dumps();
            let after_first = core_limit();
            println!("HARDEN={first:?}");
            println!("CORE-UNCHANGED={}", before == after_first);
            println!("CORE-ZERO={}", after_first == (Some(0), Some(0)));
            if first.is_ok() {
                println!("SECOND={:?}", disable_core_dumps());
            }
        }
        "harden-process" => println!("HARDEN-PROCESS={:?}", super::harden_process()),
        "harden-then-abort" => {
            let _hardened = disable_core_dumps().expect("hardened");
            std::process::abort();
        }
        "harden-then-guard" => {
            let _hardened = disable_core_dumps().expect("hardened");
            pigeon_darwin::test_support::violate_a_port_guard();
            std::thread::sleep(std::time::Duration::from_secs(10));
            std::process::exit(3);
        }
        "harden-and-wait" => {
            let _hardened = disable_core_dumps().expect("hardened");
            wait_for_the_parent();
        }
        "plain-and-wait" => wait_for_the_parent(),
        "attach" => {
            pigeon_darwin::process::exit_on_fatal_signals().expect("handlers");
            let pid: u32 = std::env::var(ATTACH_TO)
                .expect("a pid")
                .parse()
                .expect("a number");
            let attached = pigeon_darwin::test_support::try_attach(pid);
            println!(
                "ATTACH={:?}",
                attached.map_err(|error| error.raw_os_error())
            );
            // The `SIGSEGV` of a refused attach is posted to the process: give it time.
            std::thread::sleep(std::time::Duration::from_secs(2));
            std::process::exit(0);
        }
        other => panic!("unknown role {other}"),
    }
}

fn wait_for_the_parent() {
    println!("READY");
    let mut rest = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut rest);
}

/// A copy of this test binary in `directory`, signed ad hoc with `arguments`.
fn signed_copy(directory: &Path, arguments: &[&str]) -> PathBuf {
    let copy = directory.join("signed-test-binary");
    let bytes = std::fs::read(std::env::current_exe().expect("test binary")).expect("read");
    crate::test_files::write(&copy, bytes).expect("copy");
    crate::test_files::set_permissions(&copy, std::fs::Permissions::from_mode(0o700))
        .expect("executable");
    let status = crate::test_files::command("/usr/bin/codesign")
        .args(["--force", "-s", "-"])
        .args(arguments)
        .arg(&copy)
        .status()
        .expect("run codesign");
    assert!(status.success(), "codesign {arguments:?}");
    copy
}

fn hardened_copy(directory: &Path) -> PathBuf {
    signed_copy(directory, &["-o", "runtime"])
}

fn child(binary: &Path, role: &str) -> Command {
    let mut command = crate::test_files::command(binary);
    command
        .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
        .env(CHILD_ROLE, role);
    command
}

fn run(binary: &Path, role: &str) -> (ExitStatus, String) {
    output_within(child(binary, role))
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

fn waiting_target(binary: &Path, role: &str) -> Child {
    let mut target = child(binary, role)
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

fn attacher_against(target: &Child) -> (ExitStatus, String) {
    let binary = std::env::current_exe().expect("test binary");
    let mut attacher = child(&binary, "attach");
    attacher.env(ATTACH_TO, target.id().to_string());
    output_within(attacher)
}

fn end(mut target: Child) {
    drop(target.stdin.take());
    let _ = target.wait();
}

/// This test binary is linker-signed only: the hardening refuses before any change.
#[test]
fn an_unsigned_binary_is_refused_and_keeps_its_core_limit() {
    let binary = std::env::current_exe().expect("test binary");
    let (status, stdout) = run(&binary, "harden");
    assert!(status.success(), "{status:?} {stdout}");
    assert!(
        stdout.contains("HARDEN=Err(NotHardenedRuntime)"),
        "{stdout}"
    );
    assert!(stdout.contains("CORE-UNCHANGED=true"), "{stdout}");
}

#[test]
fn a_hardened_binary_with_get_task_allow_is_refused() {
    let directory = tempfile::tempdir().expect("tempdir");
    let entitlements = directory.path().join("get-task-allow.plist");
    crate::test_files::write(
        &entitlements,
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" ",
            "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "<plist version=\"1.0\"><dict>",
            "<key>com.apple.security.get-task-allow</key><true/>",
            "</dict></plist>\n"
        ),
    )
    .expect("entitlements");
    let entitlements = entitlements.to_str().expect("utf-8 path");
    let copy = signed_copy(
        directory.path(),
        &["-o", "runtime", "--entitlements", entitlements],
    );
    let (status, stdout) = run(&copy, "harden");
    assert!(status.success(), "{status:?} {stdout}");
    assert!(
        stdout.contains("HARDEN=Err(NotHardenedRuntime)"),
        "{stdout}"
    );
    assert!(stdout.contains("CORE-UNCHANGED=true"), "{stdout}");
}

/// The hardened copy hardens: the core limit is zero, soft and hard, and a second call passes.
#[test]
fn a_hardened_binary_hardens_and_sets_the_core_limit_to_zero() {
    let directory = tempfile::tempdir().expect("tempdir");
    let copy = hardened_copy(directory.path());
    let (status, stdout) = run(&copy, "harden");
    assert!(status.success(), "{status:?} {stdout}");
    assert!(
        stdout.contains(&format!("HARDEN=Ok({:?})", Hardening::CoreDumpsDisabled)),
        "{stdout}"
    );
    assert!(stdout.contains("CORE-ZERO=true"), "{stdout}");
    assert!(
        stdout.contains(&format!("SECOND=Ok({:?})", Hardening::CoreDumpsDisabled)),
        "{stdout}"
    );
}

/// The public entry on a hardened binary: the gate first, then the same hardening. With the gate
/// closed it is the typed refusal; with macOS admitted (`target_gate.rs`) it hardens. This is the
/// macOS twin of `target_tests::a_cleared_target_hardens_as_before`, which cannot run in-process
/// here: the test binary is not signed with the hardened runtime, and is refused.
#[test]
fn the_public_entry_on_a_hardened_binary_follows_the_gate() {
    let directory = tempfile::tempdir().expect("tempdir");
    let copy = hardened_copy(directory.path());
    let expected = match crate::target_gate::clear_this_build() {
        Ok(_) => format!(
            "HARDEN-PROCESS={:?}",
            Ok::<_, HardenError>(Hardening::CoreDumpsDisabled)
        ),
        Err(refused) => format!(
            "HARDEN-PROCESS={:?}",
            Err::<Hardening, _>(HardenError::TargetRefused(refused))
        ),
    };
    let (status, stdout) = run(&copy, "harden-process");
    assert!(status.success(), "{status:?} {stdout}");
    assert!(stdout.contains(&expected), "{expected}: {stdout}");
}

/// The attacher of a hardened process is killed; the attacher of the same signed binary that did
/// not harden is not: its attach is refused with `EPERM` (the control).
#[test]
fn an_attacher_of_a_hardened_process_is_killed() {
    let directory = tempfile::tempdir().expect("tempdir");
    let copy = hardened_copy(directory.path());

    let plain = waiting_target(&copy, "plain-and-wait");
    let (control, control_answer) = attacher_against(&plain);
    end(plain);
    assert_eq!(
        control.code(),
        Some(0),
        "control: {control:?} {control_answer}"
    );
    // The control's attach is refused by the kernel with `EPERM` (this test binary has no
    // debugging entitlement), at the attach itself: no wait and no detach follow it.
    assert!(
        control_answer.contains("ATTACH=Err(Some(1))"),
        "control: {control_answer}"
    );

    let hardened = waiting_target(&copy, "harden-and-wait");
    let (attacher, answer) = attacher_against(&hardened);
    end(hardened);
    assert_eq!(attacher.code(), Some(139), "{attacher:?} {answer}");
}

#[test]
fn a_hardened_process_ends_on_a_fatal_signal_with_an_exit_status() {
    let directory = tempfile::tempdir().expect("tempdir");
    let copy = hardened_copy(directory.path());
    let (status, stdout) = run(&copy, "harden-then-abort");
    assert_eq!(status.code(), Some(134), "{status:?} {stdout}");
    assert_eq!(
        status.signal(),
        None,
        "not killed by the signal: {status:?}"
    );
}

#[test]
fn a_hardened_process_ends_on_a_guard_exception_through_its_port() {
    let directory = tempfile::tempdir().expect("tempdir");
    let copy = hardened_copy(directory.path());
    let (status, stdout) = run(&copy, "harden-then-guard");
    assert_eq!(status.code(), Some(137), "{status:?} {stdout}");
    assert_eq!(status.signal(), None, "not the kernel's kill: {status:?}");
}
