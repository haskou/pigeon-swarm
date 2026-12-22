// SPDX-License-Identifier: AGPL-3.0-only
//! The device commands over a real profile that was made and never published
//! and has no node behind it: what they do before any row, notice or network
//! exists. The profile holds no own list and no notice, so the rows are empty
//! and a change id names nothing. The runs that need rows, notices and a node are
//! `tests/notices/device_commands` and `real_node/handoff`.

use pigeon_sdk::{AnswerError, ChangeId, NoticeAnswer};

use super::id;
use crate::args::DialArgs;
use crate::{
    args::{AnswerChangeArgs, Cli, Command, DevicesArgs, ProfileArgs, RevokeDeviceArgs},
    commands::{
        CommandError,
        identity::{answer_change, answer_change_to},
        revoke_device::hand_off_lines,
    },
    notice_support::{PASSWORD, account_with_one_device, reopen, unpublished_profile},
    scripted::Scripted,
};

fn profile_args(path: std::path::PathBuf) -> ProfileArgs {
    ProfileArgs {
        profile: path,
        password_file: None,
    }
}

fn answer_args(answer: NoticeAnswer) -> AnswerChangeArgs {
    AnswerChangeArgs {
        profile: profile_args("unused".into()),
        change: 7,
        answer,
    }
}

/// A change id that no notice has is refused, whatever the answer, and nothing is
/// printed. Kills: an `answer-change` that returns `Ok` without answering, a hand
/// off that is read for one answer only and swallows the refusal.
#[test]
fn an_answer_to_a_change_no_notice_has_is_refused_and_prints_nothing() {
    let (_directory, profile) = unpublished_profile();

    for answer in [NoticeAnswer::Mine, NoticeAnswer::NotMine] {
        let mut out = Vec::new();

        let outcome = answer_change_to(&answer_args(answer), &profile, &mut out);

        assert!(
            matches!(
                outcome,
                Err(CommandError::Answer(AnswerError::UnknownChange))
            ),
            "{answer:?}: {outcome:?}"
        );
        assert!(out.is_empty(), "{answer:?}: nothing is printed");
        let outcome = answer_change(&answer_args(answer), &profile);
        assert!(
            matches!(
                outcome,
                Err(CommandError::Answer(AnswerError::UnknownChange))
            ),
            "{answer:?} on standard output: {outcome:?}"
        );
    }
}

/// A change that has no notice has no hand-off line. Kills: a hand-off that
/// invents a line.
#[test]
fn a_change_with_no_notice_has_no_hand_off_line() {
    let (_directory, profile) = unpublished_profile();

    let lines = hand_off_lines(&profile, ChangeId::new(7)).unwrap();

    assert_eq!(lines, Vec::<String>::new());
}

/// An id that no row holds is refused before the question and before any line of
/// standard input is read: the answer and the password stay unread. Kills: a
/// `revoke-device` that returns `Ok` without resolving, a read before the
/// resolution.
#[test]
fn revoke_device_of_an_id_no_row_holds_is_refused_before_any_input_is_read() {
    // A profile whose first records a node confirmed: a command that talks to a node is refused
    // for any other, before it resolves the id.
    let account = account_with_one_device();
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut stdin = Scripted::piped(b"yes\npassword\n");
    let args = RevokeDeviceArgs {
        dial: DialArgs::default(),
        profile: profile_args("unused".into()),
        node: "unused: nothing dials".to_owned(),
        device: id(2),
    };

    let outcome = crate::commands::revoke_device(&args, &profile, &mut stdin, runtime.handle());

    assert!(
        matches!(outcome, Err(CommandError::NoActiveDevice { device: 2 })),
        "{outcome:?}"
    );
    assert_eq!(stdin.rest(), b"yes\npassword\n", "no line was read");
}

/// The two entries of the process fail on a profile that does not exist, with
/// the password file and no standard input to read. Kills: a `run` or a
/// `revoke_device` of the process that returns `Ok` without opening the profile.
#[test]
fn the_process_entries_of_devices_and_revoke_device_refuse_a_profile_that_is_not_there() {
    let directory = tempfile::tempdir().unwrap();
    let missing = || ProfileArgs {
        profile: directory.path().join("missing.db"),
        password_file: Some(directory.path().join("missing.password")),
    };

    let devices = Cli {
        command: Command::Devices(DevicesArgs { profile: missing() }),
    };
    assert!(crate::run(&devices).is_err(), "devices");

    let revoke = RevokeDeviceArgs {
        dial: DialArgs::default(),
        profile: missing(),
        node: "unused: nothing dials".to_owned(),
        device: id(2),
    };
    assert!(crate::revoke_device(&revoke).is_err(), "revoke_device");
    let through_run = Cli {
        command: Command::RevokeDevice(revoke),
    };
    assert!(crate::run(&through_run).is_err(), "run revoke-device");
}
