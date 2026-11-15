// SPDX-License-Identifier: AGPL-3.0-only
//! The earmark of the linking reserve against a real node (card PS-601, ADR
//! 0025 R8 and section 2.10, ADR 0021 section 2.7 and 2.14).
//!
//! Every live invitation holds 256 KiB of the linking reserve for its
//! provisioning. Four source prefixes that publish invitations of their own and
//! write their whole share of blobs into them can therefore not make an
//! admitted invitation fail at `PutIntro` after the user typed the password,
//! and an invitation the reserve cannot hold is refused at publish with
//! `QUOTA_EXCEEDED`, long before any password.
//!
//! The counts in these tests are chosen so that the **count** of live
//! invitations (the cap of ADR 0025 section 2.6.6) never refuses anything: only
//! the earmark can. A node that counts invitations and does not earmark fails
//! every test here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use common::{
    intro_node::IntroNode,
    linking::{
        Invitation, LIFETIME_MS, ROOMY_RATE, advance_ms, assert_nothing_bound, blobs_of, close,
        deliver_from, publish_as, published_from, read,
    },
};
use pigeon_proto::mailbox_v1::{ErrorCode, Response};

/// One provisioning: a message padded to the 256 KiB bucket (ADR 0025 LV8).
const PROVISIONING_BYTES: usize = 256 * 1024;

/// The default 1 GiB quota gives a 4 MiB reserve, a 1 MiB share per prefix and
/// a 1 MiB cap per queue, of which one prefix may hold a quarter.
const SHARE_BLOBS: usize = 4;

/// The four prefixes that fill the reserve with queues of their own.
const ATTACKERS: [u32; 4] = [100, 101, 102, 103];

/// The prefix the user's existing device writes from.
const EXISTING_DEVICE: u32 = 21;

/// The prefix the user's new device publishes from.
const NEW_DEVICE: u32 = 20;

fn blob() -> Vec<u8> {
    vec![0xA5; PROVISIONING_BYTES]
}

fn quota() -> Response {
    Response::Error(ErrorCode::QuotaExceeded)
}

/// One invitation per attacker prefix, then each attacker prefix writes one
/// 256 KiB blob into every one of the four invitations, so that each prefix
/// holds its whole 1 MiB share and each queue its whole 1 MiB cap (a prefix
/// holds at most 1/4 of a queue, so it cannot fill an invitation of its own).
/// Returns the invitations and the number of blobs stored.
fn four_prefixes_fill_their_share(node: &IntroNode) -> (Vec<Invitation>, usize) {
    let invitations: Vec<Invitation> = ATTACKERS
        .iter()
        .map(|prefix| published_from(node, *prefix))
        .collect();
    let mut stored = 0;
    for prefix in ATTACKERS {
        for invitation in &invitations {
            if deliver_from(node, &invitation.temporary_id(), prefix, blob()) == Response::PutIntro
            {
                stored += 1;
            }
        }
    }
    (invitations, stored)
}

#[test]
fn four_prefixes_filling_their_share_cannot_make_an_admitted_provisioning_fail() {
    let node = IntroNode::new(&ROOMY_RATE);
    // The user's invitation is admitted first and holds its 256 KiB.
    let user = published_from(&node, NEW_DEVICE);

    let (_, stored) = four_prefixes_fill_their_share(&node);

    // The reserve (16 blobs) minus the user's earmark (1 blob).
    assert_eq!(stored, 15, "the attackers take everything but the earmark");
    assert_eq!(
        deliver_from(&node, &user.temporary_id(), EXISTING_DEVICE, blob()),
        Response::PutIntro,
        "the provisioning of the user still fits after the password"
    );
    assert_eq!(blobs_of(&read(&node, &user)), 1);
}

#[test]
fn an_invitation_the_reserve_cannot_hold_is_refused_at_publish() {
    let node = IntroNode::new(&ROOMY_RATE);
    let (attackers, stored) = four_prefixes_fill_their_share(&node);
    assert_eq!(stored, 16, "the four shares are the whole 4 MiB reserve");

    // Four live invitations of sixteen: only the earmark can refuse this one.
    let user = Invitation::now(&node);
    assert_eq!(publish_as(&node, NEW_DEVICE, user.bytes()), quota());
    assert_nothing_bound(&node, &user);

    // A close gives 1 MiB back and the same bytes are admitted.
    assert_eq!(close(&node, &attackers[0]), Response::CloseLinking);
    assert_eq!(
        publish_as(&node, NEW_DEVICE, user.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(
        deliver_from(&node, &user.temporary_id(), EXISTING_DEVICE, blob()),
        Response::PutIntro
    );
}

#[test]
fn the_end_of_a_grace_gives_the_earmark_and_the_blobs_back() {
    let node = IntroNode::new(&ROOMY_RATE);
    let (_, stored) = four_prefixes_fill_their_share(&node);
    assert_eq!(stored, 16);
    let refused = Invitation::now(&node);
    assert_eq!(publish_as(&node, NEW_DEVICE, refused.bytes()), quota());

    advance_ms(&node, LIFETIME_MS);

    let user = Invitation::now(&node);
    assert_eq!(
        publish_as(&node, NEW_DEVICE, user.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(
        deliver_from(&node, &user.temporary_id(), EXISTING_DEVICE, blob()),
        Response::PutIntro
    );
}

#[test]
fn a_refused_invitation_holds_no_earmark() {
    // Reserve 1 MiB: one attacker queue holds all of it. The refused invitation
    // must not leave an earmark behind that the close of the attacker does not
    // return.
    let node = IntroNode::new(&[
        "--intro-linking-reserve-bytes",
        "1048576",
        "--linking-publish-per-hour",
        "60",
        "--linking-publish-burst",
        "20",
    ]);
    let attacker = published_from(&node, ATTACKERS[0]);
    // Four prefixes, a quarter of the queue each, fill the 1 MiB of the queue.
    for prefix in &ATTACKERS[..SHARE_BLOBS] {
        assert_eq!(
            deliver_from(&node, &attacker.temporary_id(), *prefix, blob()),
            Response::PutIntro
        );
    }
    for prefix in 30..34 {
        let refused = Invitation::now(&node);
        assert_eq!(publish_as(&node, prefix, refused.bytes()), quota());
    }
    assert_eq!(close(&node, &attacker), Response::CloseLinking);

    // The whole reserve is free again: four invitations fit, not three.
    for prefix in 40..44 {
        published_from(&node, prefix);
    }
    let fifth = Invitation::now(&node);
    assert_eq!(publish_as(&node, 50, fifth.bytes()), quota());
}

#[test]
fn a_byte_identical_retry_at_a_full_reserve_is_still_applied() {
    // Step 9 comes before the earmark check: a retry changes nothing.
    let node = IntroNode::new(&ROOMY_RATE);
    let user = published_from(&node, NEW_DEVICE);
    let (_, stored) = four_prefixes_fill_their_share(&node);
    assert_eq!(stored, 15);
    assert_eq!(
        publish_as(&node, NEW_DEVICE, user.bytes()),
        Response::PublishLinkingBundle
    );
    assert_eq!(blobs_of(&read(&node, &user)), 0);
}

#[test]
fn a_restart_starts_without_earmarks() {
    // The earmark is memory only: the restart deletes every linking row and the
    // new service holds no invitation, so it holds no part of the reserve.
    let first = IntroNode::new(&ROOMY_RATE);
    let user = published_from(&first, NEW_DEVICE);
    assert_eq!(
        deliver_from(&first, &user.temporary_id(), EXISTING_DEVICE, blob()),
        Response::PutIntro
    );
    published_from(&first, ATTACKERS[0]);
    assert_eq!(
        first.intro.linking_committed_bytes(),
        2 * PROVISIONING_BYTES as u64,
        "the stored provisioning fills one earmark, the other invitation holds one"
    );

    let second = IntroNode::in_dir(first.into_data_dir(), &ROOMY_RATE);

    assert_eq!(second.intro.linking_committed_bytes(), 0);
}
