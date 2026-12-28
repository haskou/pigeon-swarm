// SPDX-License-Identifier: AGPL-3.0-only
//! A profile whose first records were signed and kept and that no node confirmed (ADR 0014 section
//! 2.9.1), and one that never signed them, with the real binary, a real profile and a real
//! `pigeon-node` that stopped answering for the send: every command that talks to a node stops
//! before any connection (the node address of these tests is one that nobody listens on, so a
//! dial would end in another error) and names the way on; the commands that only read or change
//! the profile stay open; and `resend-first-publication` sends the kept records again and makes
//! the profile usable.

use std::path::Path;

use super::{
    MISSING_CARD, NETWORK_HEX, kdf_slots::exclusive_memory_lock, notice_support, run, stderr_of,
    stdout_of,
};
use notice_support::{PASSWORD, lost_first_send, unpublished_profile};

/// A node address that nobody listens on.
const DEAD_NODE: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// What the refusal of a profile that signed and kept its first records says.
const RESEND_WAY: &str = "`resend-first-publication`";
/// What the refusal of a profile that never signed them says.
const MAKE_WAY: &str = "`create-identity` on another --profile path";

/// The commands that talk to a node, each with the input that follows the password line.
fn commands_that_talk_to_a_node() -> Vec<(Vec<&'static str>, &'static str)> {
    vec![
        (
            vec![
                "send",
                "--node",
                DEAD_NODE,
                "--network",
                NETWORK_HEX,
                "--to",
                MISSING_CARD,
            ],
            "a message",
        ),
        (
            vec![
                "resend",
                "--node",
                DEAD_NODE,
                "--network",
                NETWORK_HEX,
                "--to",
                MISSING_CARD,
            ],
            "",
        ),
        (
            vec![
                "receive",
                "--node",
                DEAD_NODE,
                "--network",
                NETWORK_HEX,
                "--card-out",
                "/nonexistent/out.card",
            ],
            "",
        ),
        (vec!["add-contact", "--card", MISSING_CARD], ""),
        (
            vec![
                "approve-link",
                "--node",
                DEAD_NODE,
                "--network",
                NETWORK_HEX,
            ],
            "",
        ),
        (
            vec!["revoke-device", "--node", DEAD_NODE, "--device", "2"],
            "",
        ),
        (
            vec![
                "publish-device-list",
                "--node",
                DEAD_NODE,
                "--network",
                NETWORK_HEX,
            ],
            "",
        ),
    ]
}

/// Runs `arguments` on the profile at `profile` with the password line (and `more` after it) and
/// asserts that the binary refused it with `way` and sent nothing.
fn assert_refused(profile: &Path, arguments: &[&str], more: &str, way: &str) {
    let output = run(arguments, profile, &format!("{PASSWORD}\n{more}"));

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(1), "{arguments:?}: {stderr}");
    assert!(stderr.contains(way), "{arguments:?}: {stderr}");
    assert!(
        stderr.contains("nothing was sent"),
        "{arguments:?}: {stderr}"
    );
    assert_eq!(stdout_of(&output), "", "{arguments:?}");
    assert!(!stderr.contains(PASSWORD), "{arguments:?}: {stderr}");
}

/// An account that no profile of these tests holds a contact of.
const ACCOUNT_OF_NOBODY: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

/// How a command that stays open ends on a profile whose first records no node confirmed.
enum Ends {
    /// Exit code 0.
    Succeeds,
    /// Exit code 1 with this text on standard error: the typed end of the command on this input.
    FailsWith(&'static str),
}

/// What the line of a command that opens an unconfirmed profile says.
const UNCONFIRMED_LINE: &str = "but no node confirmed them: send them again with \
     `resend-first-publication` and the same --profile";
/// What the line of a command that opens a profile that never signed says.
const NEVER_SIGNED_LINE: &str = "as far as this profile knows, no node holds this account: make \
     an identity with `create-identity` on another --profile path";

/// The commands that read or change the profile and contact no node, with the input that follows
/// the password line and how each ends on that input. `change-password` is last: it changes the
/// password of the profile it runs on.
fn commands_that_stay_open() -> Vec<(Vec<&'static str>, &'static str, Ends)> {
    vec![
        (
            vec!["answer-change", "--change", "1", "--answer", "mine"],
            "",
            Ends::FailsWith("no own-device notice has this change id"),
        ),
        (
            vec!["delete-history", "--to", MISSING_CARD],
            "",
            Ends::FailsWith(MISSING_CARD),
        ),
        (vec!["history-retention", "--off"], "", Ends::Succeeds),
        (
            vec!["verify", "--card", MISSING_CARD],
            "",
            Ends::FailsWith(MISSING_CARD),
        ),
        (
            vec!["reconfirm", "--card", MISSING_CARD],
            "",
            Ends::FailsWith(MISSING_CARD),
        ),
        (vec!["devices"], "", Ends::Succeeds),
        (
            vec!["contact-devices", "--account", ACCOUNT_OF_NOBODY],
            "",
            Ends::FailsWith("this profile holds no contact of this account"),
        ),
        (
            vec![
                "accept-invitation",
                "--network",
                NETWORK_HEX,
                "/nonexistent/invitation",
            ],
            "",
            Ends::FailsWith("cannot read the invitation"),
        ),
        (vec!["unlock"], "", Ends::Succeeds),
        (
            vec!["change-password"],
            "a different long passphrase 42\na different long passphrase 42\n",
            Ends::Succeeds,
        ),
    ]
}

/// Runs every command that stays open on the profile at `profile`: each ends the way its table
/// row says and prints `line` on standard error at the open.
fn assert_stay_open(profile: &Path, line: &str) {
    for (arguments, more, ends) in commands_that_stay_open() {
        let output = run(&arguments, profile, &format!("{PASSWORD}\n{more}"));

        let stderr = stderr_of(&output);
        assert!(stderr.contains(line), "{arguments:?}: {stderr}");
        assert!(!stderr.contains(PASSWORD), "{arguments:?}: {stderr}");
        match ends {
            Ends::Succeeds => assert_eq!(output.status.code(), Some(0), "{arguments:?}: {stderr}"),
            Ends::FailsWith(text) => {
                assert_eq!(output.status.code(), Some(1), "{arguments:?}: {stderr}");
                assert!(stderr.contains(text), "{arguments:?}: {stderr}");
            }
        }
    }
}

#[test]
fn the_commands_that_talk_to_a_node_are_refused_for_an_unconfirmed_profile_before_any_connection() {
    let _lock = exclusive_memory_lock();
    let lost = lost_first_send();

    for (arguments, more) in commands_that_talk_to_a_node() {
        assert_refused(&lost.profile, &arguments, more, RESEND_WAY);
    }
}

#[test]
fn the_commands_that_talk_to_a_node_are_refused_for_a_never_signed_profile_before_any_connection() {
    let _lock = exclusive_memory_lock();
    let (directory, never_signed) = unpublished_profile();
    drop(never_signed);
    let profile = directory.path().join("offline.db");

    for (arguments, more) in commands_that_talk_to_a_node() {
        assert_refused(&profile, &arguments, more, MAKE_WAY);
    }
}

#[test]
fn the_commands_that_read_or_change_local_state_open_an_unconfirmed_profile_and_say_so() {
    let _lock = exclusive_memory_lock();
    let lost = lost_first_send();

    assert_stay_open(&lost.profile, UNCONFIRMED_LINE);
}

#[test]
fn the_commands_that_read_or_change_local_state_open_a_never_signed_profile_and_say_so() {
    let _lock = exclusive_memory_lock();
    let (directory, never_signed) = unpublished_profile();
    drop(never_signed);

    assert_stay_open(&directory.path().join("offline.db"), NEVER_SIGNED_LINE);
}

#[test]
fn the_resend_command_sends_the_kept_records_again_and_the_profile_is_usable_after_it() {
    let _lock = exclusive_memory_lock();
    let lost = lost_first_send();

    let resent = run(
        &["resend-first-publication"],
        &lost.profile,
        &format!("{PASSWORD}\n"),
    );

    assert!(resent.status.success(), "{}", stderr_of(&resent));
    let out = stdout_of(&resent);
    assert!(
        out.starts_with("account-id ") && out.trim_end().len() == "account-id ".len() + 64,
        "{out}"
    );
    let unlocked = run(&["unlock"], &lost.profile, &format!("{PASSWORD}\n"));
    assert!(unlocked.status.success(), "{}", stderr_of(&unlocked));
    let again = run(
        &["resend-first-publication"],
        &lost.profile,
        &format!("{PASSWORD}\n"),
    );
    assert_eq!(again.status.code(), Some(1));
    assert!(
        stderr_of(&again).contains("confirmed by a node already"),
        "{}",
        stderr_of(&again)
    );
    assert_eq!(stdout_of(&again), "");
}
