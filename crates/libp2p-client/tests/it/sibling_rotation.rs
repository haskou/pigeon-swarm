// SPDX-License-Identifier: AGPL-3.0-only
//! The sibling step inside the run of the rotation, against the real
//! `pigeon-node` binary over TCP on the loopback address (spec section 4.5.7,
//! "The account's own remaining devices", Q13; rows W5 and W9 of section 3.2.1;
//! ADR 0021 section 2.6). Two devices of one account made the way F06 makes
//! them: the rotating device E (a new account published as F01 does, on a wall
//! clock the test moves) and the linked device N. E then sees a list that adds a
//! third device and one that revokes it, which draws the deadline of the
//! rotation; past every deadline, one run of the rotation registers version 2
//! of E's mailbox and leaves the grant of that version in N's intro queue, and
//! N reads it there and keeps it. The node holds no `Put` in N's mailbox.
//!
//! The linking helpers are the ones of `linking_support.rs`, shared with
//! `linked_correspondents.rs`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the linking and the run futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    InboxOutcome, Messenger, NodeRoles, Profile,
    messenger::{MIN_RECEIVE_POLL_INTERVAL, RotationGrantDelivery, RoundOutcome, RoundReport},
};

use crate::linking_support::{self, ExistingDevice, blobs_of};
use crate::support::kept_versions;
use crate::support::networks::network;
use crate::support::rotating::{PAST_EVERY_DEADLINE, Rotating};
use crate::support::{self, node_process::NodeProcess};

const PASSWORD: &str = "sibling rotation test password";
const NEW_DEVICE_PASSWORD: &str = "sibling rotation new device password";
/// How long the linked device waits for the blob in its intro queue.
const MESSAGE_WAIT: Duration = Duration::from_secs(20);

/// Links a new device to `existing` through the node at `address` (the helper
/// of `linking_support.rs`), which holds no correspondent to carry.
async fn link_new_device(existing: &Rotating, address: &str, folder: &Path) -> PathBuf {
    linking_support::link_new_device(
        &ExistingDevice::of(
            &existing.profile,
            &existing.handle,
            &existing.account_id,
            PASSWORD,
        ),
        address,
        folder,
        NEW_DEVICE_PASSWORD,
        0,
    )
    .await
}

/// Spec section 4.5.7 (Q13): once the deadline has passed, one run registers
/// version + 1 and leaves its grant in the intro queue of the remaining
/// sibling, never in the sibling's mailbox; the sibling reads it from there and
/// keeps the grant of the new version, and the round is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_due_rotation_leaves_the_grant_of_the_next_version_in_the_intro_queue_of_a_linked_sibling()
 {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address, PASSWORD).await;
    let folder = tempfile::tempdir().unwrap();
    let path = link_new_device(&rotating, &address, folder.path()).await;
    let linked = Profile::open_existing_in(
        &path,
        NEW_DEVICE_PASSWORD.as_bytes(),
        &support::test_cost_environment(),
    )
    .unwrap();
    // N opens its inbox: its mailbox in `public` is registered at the node.
    let sibling =
        Messenger::new(crate::support::connector(), &linked, Arc::new(SystemClock)).unwrap();
    let mut sibling_inbox = sibling.publish_inbox(&network(), &roles).await.unwrap();
    let sibling_mailbox = linked
        .mailbox_for_test(&network())
        .unwrap()
        .expect("a mailbox");
    rotating.revoke_a_listed_device(&address, 3).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);
    let own = Messenger::new(
        crate::support::connector(),
        &rotating.profile,
        Arc::new(SystemClock),
    )
    .unwrap();

    let report = own
        .run_due_rotations(
            &network(),
            &roles,
            &RotationGrantDelivery::new(&own, &roles),
        )
        .await
        .unwrap();

    let outcomes: Vec<RoundOutcome> = report.rounds().iter().map(RoundReport::outcome).collect();
    assert_eq!(outcomes, vec![RoundOutcome::Completed]);
    let after = rotating.mailbox();
    assert_eq!(after.registration_version(), 2, "version 2 registered");
    assert!(
        rotating.profile.due_rotation_round_count().unwrap() == 0,
        "the round is gone"
    );
    assert!(
        blobs_of(&address, &sibling_mailbox).await.is_empty(),
        "the node holds no Put in the mailbox of the sibling"
    );
    let outcome = sibling_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(
        outcome.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)),
        "the sibling reads a control message from its intro queue"
    );
    assert_eq!(
        kept_versions(&linked, &after),
        vec![2],
        "the sibling keeps the grant of the new version, and only it"
    );
}
