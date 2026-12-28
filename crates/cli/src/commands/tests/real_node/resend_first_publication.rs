// SPDX-License-Identifier: AGPL-3.0-only
//! `resend-first-publication` against a real `pigeon-node`, with a real profile whose first send
//! was lost after the records were signed and kept: the entry sends the kept records again and
//! the profile reads them as confirmed; a profile that never signed them, one that a node
//! confirmed already and an address of another node get a refusal of their own and no request;
//! and the open of that state, and of a profile that never signed them, is refused for a command
//! that talks to a node and goes through for the others.

use pigeon_sdk::{FirstPublication, Profile, error::SdkError};

use super::{
    super::{CommandError, resend_first_publication, resend_first_publication::send_again},
    *,
};
use crate::{
    args::{DialArgs, ProfileArgs, ResendFirstPublicationArgs},
    input::read_input,
    logging::capture::Capture,
    notice_support::{
        LostFirstSend, PASSWORD, account_with_one_device, connector, identity_node_with,
        lost_first_send, lost_first_send_at, reopen, unpublished_profile,
    },
    profile::{Needs, unlock_profile},
};

/// A node address that nobody listens on: a command that dials it fails with a transport error, so
/// a refusal of another kind proves that nothing was dialled.
const DEAD_NODE: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

fn profile_args(path: &std::path::Path) -> ProfileArgs {
    ProfileArgs {
        profile: path.to_path_buf(),
        password_file: None,
    }
}

fn resend_args(path: &std::path::Path, node: Option<&str>) -> ResendFirstPublicationArgs {
    ResendFirstPublicationArgs {
        profile: profile_args(path),
        node: node.map(str::to_owned),
        dial: DialArgs::default(),
    }
}

fn password_line() -> crate::input::Input {
    read_input(format!("{PASSWORD}\n").as_bytes(), true).unwrap()
}

fn open(lost: &LostFirstSend) -> Profile {
    reopen(&lost.profile, PASSWORD.as_bytes())
}

#[test]
fn a_lost_first_send_reads_unconfirmed_after_a_reopen() {
    let lost = lost_first_send();

    let profile = open(&lost);

    assert_eq!(
        profile.first_publication().unwrap(),
        FirstPublication::Unconfirmed {
            node_address: lost.address.clone()
        }
    );
}

#[test]
fn the_entry_sends_the_kept_first_records_again_and_the_profile_reads_them_confirmed() {
    let lost = lost_first_send();
    let profile = open(&lost);

    block_on(resend_first_publication(
        &resend_args(&lost.profile, None),
        &profile,
    ))
    .unwrap();

    assert_eq!(
        profile.first_publication().unwrap(),
        FirstPublication::Confirmed
    );
    drop(profile);
    assert_eq!(
        open(&lost).first_publication().unwrap(),
        FirstPublication::Confirmed,
        "the confirmation is kept across a reopen"
    );
}

#[test]
fn the_entry_prints_the_account_id_line_and_a_second_run_is_refused_without_a_request() {
    let lost = lost_first_send();
    let profile = open(&lost);
    let mut out = Vec::new();

    block_on(send_again(&connector(), &lost.address, &profile, &mut out)).unwrap();

    let text = String::from_utf8(out).unwrap();
    assert!(
        text.starts_with("account-id ") && text.ends_with('\n') && text.lines().count() == 1,
        "{text}"
    );
    assert_eq!(text.trim_end().len(), "account-id ".len() + 64, "{text}");
    let again = block_on(resend_first_publication(
        &resend_args(&lost.profile, Some(DEAD_NODE)),
        &profile,
    ))
    .unwrap_err();
    assert!(
        matches!(again, CommandError::FirstPublicationConfirmed),
        "{again}"
    );
}

#[test]
fn a_confirmed_profile_gets_its_own_refusal_and_no_request() {
    let account = account_with_one_device();
    let profile = reopen(&account.first_profile, PASSWORD.as_bytes());

    let refused = block_on(resend_first_publication(
        &resend_args(&account.first_profile, Some(DEAD_NODE)),
        &profile,
    ))
    .unwrap_err();

    assert!(
        matches!(refused, CommandError::FirstPublicationConfirmed),
        "{refused}"
    );
}

#[test]
fn a_profile_that_never_signed_gets_its_own_refusal_and_no_request() {
    let (directory, profile) = unpublished_profile();

    let refused = block_on(resend_first_publication(
        &resend_args(&directory.path().join("offline.db"), Some(DEAD_NODE)),
        &profile,
    ))
    .unwrap_err();

    assert!(
        matches!(refused, CommandError::FirstPublicationNotSigned),
        "{refused}"
    );
    assert_eq!(
        profile.first_publication().unwrap(),
        FirstPublication::NotSigned
    );
}

#[test]
fn another_node_is_refused_and_the_profile_stays_unconfirmed() {
    let lost = lost_first_send();
    let (_other, other_address) = identity_node_with(&[]);
    let profile = open(&lost);

    let refused = block_on(resend_first_publication(
        &resend_args(&lost.profile, Some(&other_address)),
        &profile,
    ))
    .unwrap_err();

    assert!(
        matches!(refused, CommandError::Sdk(SdkError::Transport(_))),
        "{refused}"
    );
    assert!(matches!(
        profile.first_publication().unwrap(),
        FirstPublication::Unconfirmed { .. }
    ));
}

#[test]
fn a_node_that_does_not_answer_leaves_the_profile_unconfirmed_and_the_run_can_be_repeated() {
    let lost = lost_first_send();
    let profile = open(&lost);
    lost.node.pause();

    let failed = block_on(resend_first_publication(
        &resend_args(&lost.profile, None),
        &profile,
    ))
    .unwrap_err();
    lost.node.resume();

    assert!(
        matches!(failed, CommandError::Sdk(SdkError::Transport(_))),
        "{failed}"
    );
    assert!(matches!(
        profile.first_publication().unwrap(),
        FirstPublication::Unconfirmed { .. }
    ));
    block_on(resend_first_publication(
        &resend_args(&lost.profile, None),
        &profile,
    ))
    .unwrap();
    assert_eq!(
        profile.first_publication().unwrap(),
        FirstPublication::Confirmed
    );
}

/// Opens the profile of `args` for `needs` with the password of the fixtures.
fn open_for(args: &ProfileArgs, needs: Needs) -> Result<Profile, CommandError> {
    unlock_profile(args, &mut password_line(), needs)
}

#[test]
fn an_unconfirmed_profile_is_refused_for_a_command_that_talks_to_a_node_and_opens_for_the_others() {
    let lost = lost_first_send();
    let args = profile_args(&lost.profile);

    let refused = open_for(&args, Needs::ConfirmedAccount).err().unwrap();

    assert!(
        matches!(refused, CommandError::FirstPublicationUnconfirmed),
        "{refused}"
    );
    assert!(refused.to_string().contains("`resend-first-publication`"));
    open_for(&args, Needs::ProfileOnly).unwrap();
    open_for(&args, Needs::Resend).unwrap();
}

#[test]
fn a_never_signed_profile_is_refused_for_a_command_that_talks_to_a_node_and_opens_for_the_others() {
    let (directory, never_signed) = unpublished_profile();
    drop(never_signed);
    let args = profile_args(&directory.path().join("offline.db"));

    let refused = open_for(&args, Needs::ConfirmedAccount).err().unwrap();

    assert!(
        matches!(refused, CommandError::AccountNeverMade),
        "{refused}"
    );
    let text = refused.to_string();
    assert!(
        text.contains("as far as this profile knows, no node holds this account"),
        "{text}"
    );
    assert!(
        text.contains("`create-identity` on another --profile path"),
        "{text}"
    );
    open_for(&args, Needs::ProfileOnly).unwrap();
    open_for(&args, Needs::Resend).unwrap();
}

#[test]
fn a_confirmed_profile_opens_for_every_choice() {
    let account = account_with_one_device();
    let args = profile_args(&account.first_profile);

    for needs in [Needs::ConfirmedAccount, Needs::ProfileOnly, Needs::Resend] {
        open_for(&args, needs).unwrap();
    }
}

/// What the resend logs at `warn` for a node started with `node_flags` (the first publication
/// offered three one-time prekeys).
fn warnings_of_a_resend(node_flags: &[&str]) -> String {
    let lost = lost_first_send_at(node_flags);
    let profile = open(&lost);
    let capture = Capture::default();

    tracing::subscriber::with_default(
        crate::logging::subscriber(capture.clone(), Some("warn")),
        || {
            block_on(send_again(
                &connector(),
                &lost.address,
                &profile,
                &mut Vec::new(),
            ))
            .unwrap();
        },
    );

    capture.text()
}

#[test]
fn prekeys_the_node_did_not_add_are_warned_about_with_their_count() {
    let logged = warnings_of_a_resend(&["--max-one-time-prekeys-per-device", "2"]);

    assert!(
        logged.contains("the node did not add some one-time prekeys"),
        "{logged}"
    );
    assert!(logged.contains("rejected=1"), "{logged}");
}

#[test]
fn prekeys_that_the_node_took_all_are_not_warned_about() {
    let logged = warnings_of_a_resend(&["--max-one-time-prekeys-per-device", "3"]);

    assert!(!logged.contains("one-time prekeys"), "{logged}");
}
