// SPDX-License-Identifier: AGPL-3.0-only
//! The reviewer's counterexamples to `revoke-device` (flow F07, spec section
//! 3.2 "Revoking a device"), through the real binary and a real node, in the
//! shapes the acceptance tests beside this module do not try:
//!
//! - the device that runs the command holds an older list than the node: a
//!   sibling it never learned of was listed meanwhile. A command that signs its
//!   own held list with the revocation drops that sibling from the list every
//!   contact and every new device reads next;
//! - the node named on the command line cannot be reached after the user said
//!   yes and gave the password: a command that exits 0, or prints the success
//!   line, tells a script or the user that the device is revoked when no node
//!   holds that revocation.

use crate::notice_support::lower_key;
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;

use super::{
    Input, Known, assert_listed, assert_served, confirmed, linked_account, open, revoke, runtime,
    served_list,
};
use crate::{
    kdf_slots::exclusive_memory_lock,
    notice_support::{PASSWORD, identity_node_with, recovery_of},
};

/// One-time prekeys the third device publishes.
const PREKEYS: usize = 3;

/// The first device holds the list that names it and `B`. A third device `C`
/// is recovered from the seed and listed by the node meanwhile; the first
/// device does not learn that list. It revokes `B`: the node then serves a
/// newer list in which `B` is revoked and both the first device and `C` are
/// still listed.
#[test]
fn a_revocation_from_a_device_that_holds_an_older_list_keeps_the_sibling_listed_meanwhile() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    let third_profile = fixture.directory.path().join("third.db");
    {
        let _slot = exclusive_memory_lock();
        runtime().block_on(async {
            recovery_of(&fixture.address, &fixture.seed)
                .await
                .activate(
                    &Libp2pConnector,
                    &third_profile,
                    PASSWORD.as_bytes(),
                    PREKEYS,
                    &SystemClock,
                )
                .await
                .unwrap();
        });
    }
    let third_key = open(&third_profile).device_public_key().unwrap();
    let with_third = served_list(&fixture).version();
    assert_listed(&fixture, &lower_key(&third_key));

    let run = revoke(
        &fixture.first_profile,
        &fixture.address,
        known.b_id,
        &confirmed(),
        Input::Closed,
    );

    run.expect_code(0).expect_no_secret(&fixture);
    let served = served_list(&fixture).version();
    assert!(
        served > with_third,
        "a newer list is served: {served} after {with_third}"
    );
    assert_served(&fixture, served, &[&known.b_key]);
    assert_listed(&fixture, &known.a_key);
    assert_listed(&fixture, &lower_key(&third_key));
}

/// The user says yes and gives the password, and the node named by `--node`
/// is gone. The command fails: a non-zero exit, no success line on standard
/// output, no secret printed, and the node of the account serves the list it
/// served.
#[test]
fn a_node_that_cannot_be_reached_after_the_confirmation_gives_no_success() {
    let fixture = linked_account();
    let known = Known::of(&fixture);
    let version = served_list(&fixture).version();
    let gone = {
        let (node, address) = identity_node_with(&[]);
        drop(node);
        address
    };

    let run = revoke(
        &fixture.first_profile,
        &gone,
        known.b_id,
        &confirmed(),
        Input::Closed,
    );

    assert!(!run.timed_out, "stderr: {}", run.stderr);
    assert!(
        run.code.is_some_and(|code| code != 0),
        "exit code {:?}\nstderr: {}",
        run.code,
        run.stderr
    );
    assert!(
        !run.stdout.contains("revoked"),
        "no success line: {}",
        run.stdout
    );
    run.expect_no_secret(&fixture);
    assert_eq!(served_list(&fixture).version(), version);
    assert_listed(&fixture, &known.b_key);
}
