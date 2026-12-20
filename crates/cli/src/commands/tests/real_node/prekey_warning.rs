// SPDX-License-Identifier: AGPL-3.0-only
//! The warning of `create-identity` when the node did not add some of the
//! one-time prekeys, against a real `pigeon-node`: the warning is logged when
//! the node rejected prekeys, with their count, and is not logged when it took
//! them all.
//! The node's cap per device (`--max-one-time-prekeys-per-device`) makes it
//! reject.

use super::super::publish_identity;
use super::*;
use crate::{
    args::CreateIdentityArgs,
    logging::capture::Capture,
    notice_support::{identity_node_with, new_identity},
};

/// What `create-identity` logs at `warn` while it publishes `prekeys` one-time
/// prekeys to a node started with `node_flags`.
fn warnings_of_a_publication(node_flags: &[&str], prekeys: usize) -> String {
    let (_node, address) = identity_node_with(node_flags);
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("new.db");
    let (mut identity, _seed) = new_identity(&profile);
    let creating = CreateIdentityArgs {
        third_party: pigeon_sdk::node_address::ThirdPartyAddresses::PublicOnly,
        profile: ProfileArgs {
            profile,
            password_file: None,
        },
        node: address,
        networks: vec![b"public".to_vec()],
        one_time_prekeys: prekeys,
        allow_non_terminal_seed_output: true,
        first_run: pigeon_sdk::profile::FirstRunChoice::FollowSelection,
    };
    let capture = Capture::default();

    // The warning is logged by the future that `block_on` polls on this thread.
    tracing::subscriber::with_default(
        crate::logging::subscriber(capture.clone(), Some("warn")),
        || block_on(publish_identity(&creating, &mut identity)).unwrap(),
    );

    capture.text()
}

#[test]
fn prekeys_above_the_cap_of_the_node_are_warned_about_with_their_count() {
    let logged = warnings_of_a_publication(&["--max-one-time-prekeys-per-device", "2"], 5);

    assert!(
        logged.contains("the node did not add some one-time prekeys"),
        "{logged}"
    );
    assert!(logged.contains("rejected=3"), "{logged}");
}

#[test]
fn prekeys_that_the_node_took_all_are_not_warned_about() {
    let logged = warnings_of_a_publication(&["--max-one-time-prekeys-per-device", "5"], 5);

    assert!(!logged.contains("one-time prekeys"), "{logged}");
    assert!(!logged.contains("rejected"), "{logged}");
}
