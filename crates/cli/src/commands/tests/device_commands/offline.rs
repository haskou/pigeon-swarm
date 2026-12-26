// SPDX-License-Identifier: AGPL-3.0-only
//! The device commands over a real profile that was made and never published
//! and has no node behind it: what they do before any row, notice or network
//! exists. The profile holds no own list and no notice, so the rows are empty
//! and a change id names nothing. The runs that need rows, notices and a node are
//! `tests/notices/device_commands` and `real_node/handoff`. The tests of a node that gives no answer
//! run on the published profile of the SDK scene, over a connector that only fails.

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_sdk::{
    AnswerError, ChangeId, NoticeAnswer, Profile,
    error::TransportError,
    port::{DirectoryConnector, NetworkEntry},
    test_support::OwnDeviceScene,
};

use super::{id, keys, listed, rows_of};
use crate::args::DialArgs;
use crate::{
    args::{AnswerChangeArgs, Cli, Command, DevicesArgs, ProfileArgs, RevokeDeviceArgs},
    commands::{
        CommandError,
        identity::{answer_change, answer_change_to},
        revoke_device::{hand_off_lines, publish, resolve::resolve},
    },
    notice_support::{PASSWORD, account_with_one_device, reopen, runtime, unpublished_profile},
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

/// The password of the profile that [`OwnDeviceScene::create`] makes.
const SCENE_PASSWORD: &[u8] = b"own device scene test password";

/// A connector whose every connection ends in the failure it holds.
struct FailsWith(fn() -> TransportError);

impl DirectoryConnector for FailsWith {
    type Node = <Libp2pConnector as DirectoryConnector>::Node;

    fn connect_directory(
        &self,
        _entry: NetworkEntry<'_>,
        _address: &str,
    ) -> impl Future<Output = Result<Self::Node, TransportError>> + Send {
        std::future::ready(Err((self.0)()))
    }
}

fn no_route() -> TransportError {
    TransportError::connect(std::io::Error::other("no route to the node"))
}

fn refusal() -> TransportError {
    TransportError::DirectoryRefused {
        code: 1.try_into().unwrap(),
        current: None,
    }
}

/// What `revoke-device` tells the person when `failure` meets the revocation of this device
/// (`own`) or of another one.
fn told(own: bool, failure: fn() -> TransportError) -> String {
    let folder = tempfile::tempdir().unwrap();
    let _scene = OwnDeviceScene::create(folder.path());
    let path = folder.path().join("profile.db");
    let profile: Profile = reopen(&path, SCENE_PASSWORD);
    let this = *profile.own_device_rows().unwrap()[0].key();
    let [other] = keys();
    let rows = rows_of(&listed(&[(1, this), (2, other)]), &this);
    let target = resolve(&rows, id(if own { 1 } else { 2 })).unwrap();
    let authorization = profile.authorize(SCENE_PASSWORD).unwrap();

    let connector = FailsWith(failure);
    let sent = publish(&profile, authorization, &connector, "node", &target);

    runtime().block_on(sent).unwrap_err().to_string()
}

/// The person can tell a node that gave no answer from one that answered with a refusal: only the
/// first text says that the node was not reached. Nothing was signed in either case.
#[test]
fn a_revocation_tells_a_node_that_gave_no_answer_from_one_that_refused() {
    for own in [true, false] {
        let device = if own { 1 } else { 2 };
        let not_published = if own {
            CommandError::OwnRevocationNotPublished {
                device,
                kept: false,
            }
        } else {
            CommandError::RevocationNotPublished {
                device,
                kept: false,
            }
        };

        assert_eq!(
            told(own, no_route),
            "cannot reach the node; nothing was signed",
            "own key: {own}"
        );
        assert_eq!(
            told(own, refusal),
            not_published.to_string(),
            "own key: {own}"
        );
    }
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
