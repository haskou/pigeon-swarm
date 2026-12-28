// SPDX-License-Identifier: AGPL-3.0-only
//! What the core limit and the dump filter do to the process and to a program
//! it starts. Each case runs in a child process, because a lowered hard limit
//! and an emptied filter stay.

use std::{fs, io, os::unix::process::ExitStatusExt as _, process::Stdio};

use pigeon_fsio::core_filter::exclude_own_memory;
use pigeon_test_support::{child_test::run_child_test, files};
use rustix::process::{
    DumpableBehavior, Pid, Signal, dumpable_behavior, geteuid, kill_process, set_dumpable_behavior,
};

use super::{Hardening, harden_process, set_core_limit, tests::core_limit};

/// Makes a child side run and names its case; it holds no secret.
const CASE_VARIABLE: &str = "PIGEON_CORE_LIMIT_CASE";
const HARD_ZERO: &str = "hard limit zero";
const HARDENED: &str = "hardened";
const CONTROL_ZERO: &str = "control at limit zero";
const NOT_DUMPABLE_FIRST: &str = "not dumpable first";
/// Limits above 1 from which a process may start: the next value and one page.
const HIGHER_STARTS: [u64; 2] = [2, 4096];
/// What the crash child prints before the core flag of the program it ended.
const DUMPED_PREFIX: &str = "DUMPED=";
/// What the hard-limit child prints before its answer.
const HARD_LIMIT_PREFIX: &str = "HARD_LIMIT=";
const KEPT: &str = "kept at 0";
const RAISABLE: &str = "raisable by this process";
/// What the filter child prints before the filters it saw.
const FILTERS_PREFIX: &str = "FILTERS=";
/// A dump filter that holds no kind of memory.
const EMPTY_FILTER: &str = "00000000";

fn case() -> Option<String> {
    std::env::var(CASE_VARIABLE).ok()
}

#[test]
fn hard_limit_zero_child() {
    if case().as_deref() != Some(HARD_ZERO) {
        return;
    }
    set_core_limit(0).expect("lowering needs no privilege");
    if set_core_limit(1).is_ok() {
        println!("{HARD_LIMIT_PREFIX}{RAISABLE}");
        return;
    }
    assert_eq!(
        harden_process().expect("a hard limit of 0 is no reason to refuse"),
        Hardening::CoreDumpsDisabled
    );
    assert_eq!(core_limit(), (Some(0), Some(0)));
    assert_eq!(
        dumpable_behavior().expect("PR_GET_DUMPABLE"),
        DumpableBehavior::NotDumpable
    );
    println!("{HARD_LIMIT_PREFIX}{KEPT}");
}

/// The case is the limit, soft and hard, that the child sets for itself first.
#[test]
fn higher_start_child() {
    let Some(start) = case().and_then(|case| case.parse::<u64>().ok()) else {
        return;
    };
    set_core_limit(start).expect("the parent checked that the hard limit allows it");
    assert_eq!(core_limit(), (Some(start), Some(start)), "control");
    assert_eq!(
        harden_process().expect("harden_process"),
        Hardening::CoreDumpsDisabled
    );
    assert_eq!(core_limit(), (Some(1), Some(1)));
}

#[test]
fn a_higher_core_limit_is_lowered_to_one() {
    let (_, hard) = core_limit();
    for start in HIGHER_STARTS {
        if hard.is_some_and(|hard| hard < start) {
            eprintln!("note: start {start} skipped, the hard RLIMIT_CORE is {hard:?} here");
            continue;
        }
        run_child_test(
            "hardening::core_limit_tests::higher_start_child",
            &[(CASE_VARIABLE, start.to_string())],
            &[],
        );
    }
}

/// Runs the child test `name` as `case` and returns what it printed after
/// `prefix`, so a child that measured nothing cannot pass unseen.
fn answer_of(name: &str, case: &str, prefix: &str) -> String {
    let output = run_child_test(
        &format!("hardening::core_limit_tests::{name}"),
        &[(CASE_VARIABLE, case)],
        &[],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let Some((_, answer)) = stdout.lines().find_map(|line| line.split_once(prefix)) else {
        panic!("the child printed no answer: {stdout}");
    };
    answer.to_owned()
}

#[test]
fn a_hard_limit_of_zero_stays_and_the_process_is_still_made_not_dumpable() {
    let answer = answer_of("hard_limit_zero_child", HARD_ZERO, HARD_LIMIT_PREFIX);
    if answer == RAISABLE {
        eprintln!("note: skipped, this process may raise a hard limit of 0");
        return;
    }
    assert_eq!(answer, KEPT);
}

/// Starts `sleep`, a new program and so dumpable again, ends it with
/// `SIGABRT` and prints whether the kernel says that it was dumped.
#[test]
fn aborted_program_child() {
    let limit = match case().as_deref() {
        Some(HARDENED) => {
            let _hardening = harden_process().expect("harden_process");
            "1"
        }
        Some(CONTROL_ZERO) => {
            set_core_limit(0).expect("lowering needs no privilege");
            "0"
        }
        _ => return,
    };
    let mut program = files::command("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .expect("sleep starts");
    let folder = format!("/proc/{}", program.id());
    let limits = fs::read_to_string(format!("{folder}/limits"));
    let dumpable = fs::read(format!("{folder}/environ")).is_ok();
    // The program ends before any assertion, so a failure leaves none running.
    kill_process(Pid::from_child(&program), Signal::ABORT).expect("SIGABRT is sent");
    let status = program.wait().expect("sleep is reaped");

    let limits = limits.expect("the limits of the program");
    let inherited: Vec<&str> = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .expect("the core limit line")
        .split_whitespace()
        .take(2)
        .collect();
    assert_eq!(inherited, [limit, limit], "the program inherits the limit");
    assert!(dumpable, "a new program is dumpable again");
    assert_eq!(status.signal(), Some(Signal::ABORT.as_raw()));
    println!("{DUMPED_PREFIX}{}", status.core_dumped());
}

/// Whether the kernel dumped the program that the child of `case` ended.
fn dumped(case: &str) -> bool {
    match answer_of("aborted_program_child", case, DUMPED_PREFIX).as_str() {
        "true" => true,
        "false" => false,
        other => panic!("not an answer: {other}"),
    }
}

#[test]
fn a_program_started_by_a_hardened_process_is_not_dumped_when_it_aborts() {
    let pattern = fs::read_to_string("/proc/sys/kernel/core_pattern").expect("core_pattern");
    if pattern.starts_with('@') {
        eprintln!("note: skipped, a core socket reads no limit (ADR 0001 section 2.12)");
        return;
    }
    if core_limit().1 == Some(0) {
        eprintln!("note: skipped, the hard RLIMIT_CORE is already 0 here");
        return;
    }
    assert!(!dumped(HARDENED), "the kernel dumped the program");
    // Control: at limit 0 a dump program is started and takes the image.
    if dumped(CONTROL_ZERO) {
        eprintln!("control: at limit 0 the dump program took the image");
    } else {
        eprintln!(
            "note: control skipped, no dump program takes an image at limit 0 here \
             (core_pattern {pattern:?}), so this run does not tell 1 from 0"
        );
    }
}

/// The dump filter of a program that this process starts.
fn filter_of_a_started_program() -> String {
    let output = files::command("cat")
        .arg("/proc/self/coredump_filter")
        .output()
        .unwrap_or_else(|error| panic!("cat cannot run: {error}"));
    assert!(output.status.success(), "cat reads its filter: {output:?}");
    String::from_utf8_lossy(&output.stdout)
        .trim_end()
        .to_owned()
}

/// Prints the filter of a program started before the change of its case and
/// of one started after it.
#[test]
fn filter_child() {
    let Some(case) = case() else { return };
    let before = filter_of_a_started_program();
    match case.as_str() {
        HARDENED => {
            let _hardening = harden_process().expect("harden_process");
            // `harden_process` ignores an error of this call, so it is called
            // here: an empty filter needs no write, which would be refused now.
            exclude_own_memory().expect("a second call on a process that is not dumpable");
        }
        HARD_ZERO => {
            set_core_limit(0).expect("lowering needs no privilege");
            let _hardening = harden_process().expect("harden_process");
        }
        NOT_DUMPABLE_FIRST => {
            set_dumpable_behavior(DumpableBehavior::NotDumpable).expect("PR_SET_DUMPABLE");
            if !geteuid().is_root() && before != EMPTY_FILTER {
                let refused = exclude_own_memory().expect_err("the write comes too late");
                assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
            }
            assert_eq!(
                harden_process().expect("a filter that stays does not end the start"),
                Hardening::CoreDumpsDisabled
            );
        }
        _ => return,
    }
    println!("{FILTERS_PREFIX}{before} {}", filter_of_a_started_program());
}

/// The filters before and after the change of `case`, or `None` with a note
/// where the filter of this system is already empty.
fn filters(case: &str) -> Option<(String, String)> {
    let answer = answer_of("filter_child", case, FILTERS_PREFIX);
    let Some((before, after)) = answer.split_once(' ') else {
        panic!("not two filters: {answer}");
    };
    if before == EMPTY_FILTER {
        eprintln!("note: skipped, the dump filter is already empty on this system");
        return None;
    }
    Some((before.to_owned(), after.to_owned()))
}

#[test]
fn a_program_started_by_a_hardened_process_has_an_empty_dump_filter() {
    if let Some((_, after)) = filters(HARDENED) {
        assert_eq!(after, EMPTY_FILTER);
    }
}

#[test]
fn the_dump_filter_is_empty_too_where_the_hard_limit_is_zero() {
    if let Some((_, after)) = filters(HARD_ZERO) {
        assert_eq!(after, EMPTY_FILTER);
    }
}

/// Why `harden_process` empties the filter before `PR_SET_DUMPABLE`.
#[test]
fn a_process_that_is_not_dumpable_can_no_longer_change_its_dump_filter() {
    if geteuid().is_root() {
        eprintln!("note: skipped, root may write the filter of any process");
        return;
    }
    if let Some((before, after)) = filters(NOT_DUMPABLE_FIRST) {
        assert_eq!(after, before);
    }
}
