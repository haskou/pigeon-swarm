// SPDX-License-Identifier: AGPL-3.0-only
//! What `create-identity` says when its first send fails, against a real `pigeon-node`: after the
//! first records were signed and kept it names `resend-first-publication` with the same
//! `--profile` and keeps the cause; before that nothing was signed and it does not.

use std::error::Error as _;

use super::super::identity::publish_identity_at;
use super::*;
use crate::{
    args::{CreateIdentityArgs, DialArgs},
    notice_support::{FreezingClock, identity_node_with, new_identity},
};
use pigeon_platform::clock::SystemClock;

/// A node address that nobody listens on.
const DEAD_NODE: &str =
    "/ip4/127.0.0.1/tcp/1/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

fn creating(profile: std::path::PathBuf, node: String) -> CreateIdentityArgs {
    CreateIdentityArgs {
        dial: DialArgs::default(),
        profile: ProfileArgs {
            profile,
            password_file: None,
        },
        node,
        networks: vec![b"public".to_vec()],
        one_time_prekeys: 3,
        allow_non_terminal_seed_output: true,
        first_run: pigeon_sdk::profile::FirstRunChoice::FollowSelection,
    }
}

#[test]
fn a_send_lost_after_the_keep_names_the_resend_command_and_keeps_the_cause() {
    let (node, address) = identity_node_with(&[]);
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("kept.db");
    let (mut identity, _seed) = new_identity(&profile);
    let args = creating(profile.clone(), address);

    let failed = block_on(publish_identity_at(
        &args,
        &mut identity,
        &FreezingClock::of(&node),
    ))
    .unwrap_err();
    node.resume();

    assert!(
        matches!(failed, CommandError::FirstRecordsNotConfirmed { .. }),
        "{failed}"
    );
    let text = failed.to_string();
    assert!(text.contains("`resend-first-publication`"), "{text}");
    assert!(text.contains(profile.to_str().unwrap()), "{text}");
    assert!(
        failed
            .source()
            .is_some_and(|cause| !cause.to_string().is_empty()),
        "the cause is kept"
    );
}

#[test]
fn a_failure_before_the_keep_passes_on_as_it_is_and_does_not_name_the_resend_command() {
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("nothing-kept.db");
    let (mut identity, _seed) = new_identity(&profile);
    let args = creating(profile, DEAD_NODE.to_owned());

    let failed = block_on(publish_identity_at(&args, &mut identity, &SystemClock)).unwrap_err();

    assert!(matches!(failed, CommandError::Sdk(_)), "{failed}");
    assert!(
        !failed.to_string().contains("resend-first-publication"),
        "{failed}"
    );
}
