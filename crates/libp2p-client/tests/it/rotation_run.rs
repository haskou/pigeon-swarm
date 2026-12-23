// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device revoke rotation against the real `pigeon-node` binary over
//! TCP on the loopback address (spec section 4.5.7; rows W3, W5 and W8 of
//! section 3.2.1; ADR 0021 section 2.6). Device A of a new account, made the
//! way F01 makes it, and an accepted correspondent B (each added the other's
//! card, as the user does). A sees a list that adds a sibling and then one that
//! revokes it, both published at the node and observed by A, which draws the
//! deadline of the rotation; the wall clock of A's profile then moves past
//! every deadline. One run of the rotation registers version 2 of A's mailbox
//! at the node with a new write key, and B reads, from its intro queue, the
//! grant of that version. A lost answer of the node to that registration is
//! sent again as the same bytes after 60 s (the retry of rows W6 and W7); only
//! the next open, which no longer has those bytes, resumes at one further
//! version. A node that is down at the deadline gets the new key from the same
//! open, once it is back.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(
    clippy::large_futures,
    reason = "the run and the inbox futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{sync::Arc, time::Duration};

use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_sdk::{
    InboxOutcome, Messenger, NodeRoles, RotationRetryCause,
    messenger::{
        MIN_RECEIVE_POLL_INTERVAL, PendingStep, RotationGrantDelivery, RoundOutcome, RoundReport,
    },
    port::{DirectoryConnector, NodeConnector},
};

use crate::support::contact::Contact;
use crate::support::faulty::{FaultPlan, Faulty, Op, Rule};
use crate::support::kept_versions;
use crate::support::rotating::{PAST_EVERY_DEADLINE, Rotating};
use crate::support::{networks::network, node_process::NodeProcess};

mod crash_points;
use crash_points::{Answer, put_with};

const PASSWORD: &str = "rotation run test password";
/// How long B waits for the grant-only message in its intro queue.
const MESSAGE_WAIT: Duration = Duration::from_secs(20);

/// Spec section 4.5.7: once the deadline has passed, one run registers version
/// + 1 with a new write key at the class U node and hands each active device of
/// an accepted correspondent the grant of that version, and the round is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_due_rotation_registers_the_next_version_at_a_real_node_and_the_correspondent_keeps_its_grant()
 {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address, PASSWORD).await;
    let correspondent = Contact::published_at(&address).await;
    let own = Messenger::new(
        crate::support::connector(),
        &rotating.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let other = Messenger::new(
        crate::support::connector(),
        &correspondent.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    // Both open their inboxes (version 1 of A's mailbox is registered) and add
    // the other's card.
    let _own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &roles).await.unwrap();
    add_each_others_card(&own, &other, &roles).await;
    rotating.revoke_a_listed_device(&address, 2).await;
    let before = rotating.mailbox();
    assert_eq!(before.registration_version(), 1);
    let first_key = MailboxWriteKey::public_key(before.write_key()).unwrap();
    rotating.clock.advance(PAST_EVERY_DEADLINE);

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
    assert_eq!(after.registration_version(), 2);
    assert_ne!(
        MailboxWriteKey::public_key(after.write_key()).unwrap(),
        first_key,
        "a new write key"
    );
    assert_eq!(
        rotating
            .profile
            .registered_version_for_test(&after, &address)
            .unwrap(),
        Some(2),
        "the node accepted version 2"
    );
    assert!(
        rotating.profile.due_rotation_round_count().unwrap() == 0,
        "the round is gone"
    );
    let outcome = other_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(
        outcome.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)),
        "the correspondent reads a grant-only message"
    );
    assert_eq!(
        kept_versions(&correspondent.profile, &after),
        vec![2],
        "the grant of the new version is kept"
    );
}

/// The node takes the next registration of the plan and its answer is
/// lost on the way back, as a connection that drops after the request. The
/// rule names the registration by its number, counted from the calls the plan
/// has seen, so it hits the one the test runs next.
fn lose_the_next_registration_answer(plan: &FaultPlan) {
    plan.set_rules([Rule::on(Op::Register)
        .call(plan.calls(Op::Register) + 1)
        .lose()]);
}

/// `one` and `two` add the other's card, as the user does: each is then an
/// accepted correspondent of the other.
async fn add_each_others_card<A, B>(
    one: &Messenger<'_, A>,
    two: &Messenger<'_, B>,
    roles: &NodeRoles,
) where
    A: NodeConnector + DirectoryConnector,
    B: NodeConnector + DirectoryConnector,
{
    one.add_contact(&two.contact_card(roles).await.unwrap())
        .await
        .unwrap();
    two.add_contact(&one.contact_card(roles).await.unwrap())
        .await
        .unwrap();
}

/// One run of the rotation of `messenger` into its own delivery: how each round
/// ended.
async fn run_outcomes<C: NodeConnector + DirectoryConnector>(
    messenger: &Messenger<'_, C>,
    roles: &NodeRoles,
) -> Vec<RoundOutcome> {
    let report = messenger
        .run_due_rotations(
            &network(),
            roles,
            &RotationGrantDelivery::new(messenger, roles),
        )
        .await
        .unwrap();
    report.rounds().iter().map(RoundReport::outcome).collect()
}

/// Spec section 4.5.3; ADR 0021 section 2.3; row W5: the node took
/// version 2 and its answer was lost, so the device did not record it. The
/// next open (a new messenger: the retry of the open that lost the answer, with
/// the bytes it signed, is gone) sends version 2 again with a fresh signature,
/// which the node refuses as other bytes of the held version; the device
/// rotates once, to version 3, and the round completes with the grant of
/// version 3. A restart after that signs nothing more.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_registration_answer_resumes_at_one_further_version_and_a_restart_signs_no_other() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address, PASSWORD).await;
    let correspondent = Contact::published_at(&address).await;
    let plan = FaultPlan::new([]);
    let connector = Faulty::new(crate::support::connector(), plan.clone());
    let own = Messenger::new(connector, &rotating.profile, Arc::new(SystemClock)).unwrap();
    let other = Messenger::new(
        crate::support::connector(),
        &correspondent.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &roles).await.unwrap();
    add_each_others_card(&own, &other, &roles).await;
    rotating.revoke_a_listed_device(&address, 2).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);
    let delivery = RotationGrantDelivery::new(&own, &roles);

    lose_the_next_registration_answer(&plan);
    let lost = own
        .run_due_rotations(&network(), &roles, &delivery)
        .await
        .unwrap();

    let outcomes: Vec<RoundOutcome> = lost.rounds().iter().map(RoundReport::outcome).collect();
    assert_eq!(
        outcomes,
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    let unrecorded = rotating.mailbox();
    assert_eq!(unrecorded.registration_version(), 2);
    assert_eq!(
        rotating
            .profile
            .registered_version_for_test(&unrecorded, &address)
            .unwrap(),
        None,
        "the device did not record what the node took"
    );

    let next_open = Messenger::new(
        crate::support::connector(),
        &rotating.profile,
        Arc::new(SystemClock),
    )
    .unwrap();

    assert_eq!(
        run_outcomes(&next_open, &roles).await,
        vec![RoundOutcome::Completed]
    );
    let after = rotating.mailbox();
    assert_eq!(
        after.registration_version(),
        3,
        "one rotation past the refusal"
    );
    assert_ne!(
        MailboxWriteKey::public_key(after.write_key()).unwrap(),
        MailboxWriteKey::public_key(unrecorded.write_key()).unwrap(),
        "version 3 has its own key"
    );
    assert_eq!(
        rotating
            .profile
            .registered_version_for_test(&after, &address)
            .unwrap(),
        Some(3)
    );
    let outcome = other_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(outcome.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)));
    let kept = kept_versions(&correspondent.profile, &after);
    assert_eq!(kept, vec![3], "the grant carries version 3");
    drop((delivery, own_inbox, next_open));
    drop(own);

    a_restart_signs_no_other_version(rotating, &roles, &address).await;
}

/// A restart of the device after the round completed finds no round due and keeps version 3.
async fn a_restart_signs_no_other_version(rotating: Rotating, roles: &NodeRoles, address: &str) {
    let rotating = rotating.restart();
    let own = Messenger::new(
        crate::support::connector(),
        &rotating.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let restarted = own
        .run_due_rotations(&network(), roles, &RotationGrantDelivery::new(&own, roles))
        .await
        .unwrap();

    assert!(
        restarted.rounds().is_empty(),
        "no round is due after a restart"
    );
    let stored = rotating.mailbox();
    assert_eq!(stored.registration_version(), 3, "no fourth version");
    assert_eq!(
        rotating
            .profile
            .registered_version_for_test(&stored, address)
            .unwrap(),
        Some(3)
    );
}

/// Rows W6 and W7 against the real node: the node took version 2 and its answer
/// was lost. The same open sends the same signed bytes again after 60 s, which
/// the node answers `Ok` as a repeat of the held record: the round completes at
/// version 2, no further version is made, and the grant carries version 2. The
/// retry reads the clock of its messenger, a manual one here, so no test waits
/// 60 seconds.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_registration_answer_is_sent_again_as_the_same_bytes_and_makes_no_further_version() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address, PASSWORD).await;
    let correspondent = Contact::published_at(&address).await;
    let plan = FaultPlan::new([]);
    let connector = Faulty::new(crate::support::connector(), plan.clone());
    let retry_clock = ManualClock::at_unix_secs(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    let own = Messenger::new(connector, &rotating.profile, Arc::new(retry_clock.clone())).unwrap();
    let other = Messenger::new(
        crate::support::connector(),
        &correspondent.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &roles).await.unwrap();
    add_each_others_card(&own, &other, &roles).await;
    rotating.revoke_a_listed_device(&address, 2).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);
    let delivery = RotationGrantDelivery::new(&own, &roles);

    lose_the_next_registration_answer(&plan);
    let lost = own
        .run_due_rotations(&network(), &roles, &delivery)
        .await
        .unwrap();

    let outcomes: Vec<RoundOutcome> = lost.rounds().iter().map(RoundReport::outcome).collect();
    assert_eq!(
        outcomes,
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    let status = own.rotation_status();
    assert_eq!(status.len(), 1, "the pending rotation is shown");
    assert_eq!(status[0].cause(), RotationRetryCause::NoAnswer);
    let unrecorded = rotating.mailbox();
    assert_eq!(unrecorded.registration_version(), 2);

    retry_clock.advance(Duration::from_secs(60));

    assert_eq!(
        run_outcomes(&own, &roles).await,
        vec![RoundOutcome::Completed]
    );
    assert!(own.rotation_status().is_empty(), "the node accepted it");
    let after = rotating.mailbox();
    assert_eq!(
        after.registration_version(),
        2,
        "the same bytes were a repeat for the node: no rotation"
    );
    assert_eq!(
        rotating
            .profile
            .registered_version_for_test(&after, &address)
            .unwrap(),
        Some(2)
    );
    let outcome = other_inbox
        .receive(MESSAGE_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(outcome.is_ok_and(|outcome| matches!(outcome, InboxOutcome::Control)));
    assert_eq!(
        kept_versions(&correspondent.profile, &after),
        vec![2],
        "the grant carries version 2"
    );
    drop((delivery, own_inbox));
}

/// The inbox of the same open registers the mailbox with the record the pending
/// rotation kept for its version (ADR 0021 section 2.3): the node took version
/// 2 and its answer was lost, the open then publishes the inbox, and the node
/// answers the same bytes `Ok` as a repeat. A fresh signature would be other
/// bytes, `DENIED`, and rotate the write key for nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_inbox_of_an_open_whose_registration_answer_was_lost_sends_the_same_bytes() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address, PASSWORD).await;
    let plan = FaultPlan::new([]);
    let connector = Faulty::new(crate::support::connector(), plan.clone());
    let own = Messenger::new(connector, &rotating.profile, Arc::new(SystemClock)).unwrap();
    let first_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    rotating.revoke_a_listed_device(&address, 2).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);

    lose_the_next_registration_answer(&plan);
    assert_eq!(
        run_outcomes(&own, &roles).await,
        vec![RoundOutcome::Pending(PendingStep::Registration)]
    );
    let inbox = own.publish_inbox(&network(), &roles).await;

    assert!(inbox.is_ok(), "the node answered the repeat Ok");
    let after = rotating.mailbox();
    assert_eq!(after.registration_version(), 2, "no rotation for nothing");
    assert_eq!(
        rotating
            .profile
            .registered_version_for_test(&after, &address)
            .unwrap(),
        Some(2)
    );
    assert!(own.rotation_status().is_empty(), "the node accepted it");
    drop((first_inbox, inbox));
}

/// One dropped connection at the deadline, with an app that stays open: the
/// round is tried again on the schedule and needs no new open. The node then
/// refuses the write key the revoked device holds, which it took until that
/// moment.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_comes_back_gets_the_new_key_from_the_open_that_met_it_down() {
    let (mut node, address) = NodeProcess::busy_identities_and_mailboxes_on_a_fixed_port();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address, PASSWORD).await;
    let retry_clock = ManualClock::at_unix_secs(1_800_000_000);
    let own = Messenger::new(
        crate::support::connector(),
        &rotating.profile,
        Arc::new(retry_clock.clone()),
    )
    .unwrap();
    drop(own.publish_inbox(&network(), &roles).await.unwrap());
    let old = rotating.mailbox();
    rotating.revoke_a_listed_device(&address, 2).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);

    node.stop();
    let met_down = run_outcomes(&own, &roles).await;
    node.restart();
    assert_eq!(node.address(), address, "the same node at the same address");

    let waiting = vec![RoundOutcome::Pending(PendingStep::Registration)];
    assert_eq!(met_down, waiting);
    assert_eq!(
        own.rotation_status()[0].cause(),
        RotationRetryCause::NoAnswer
    );
    assert_eq!(run_outcomes(&own, &roles).await, waiting, "not before 60 s");
    assert_eq!(
        put_with(&address, &old.mailbox_id(), old.write_key()).await,
        Answer::Accepted,
        "the node still takes the old key"
    );
    retry_clock.advance(Duration::from_secs(60));
    assert_eq!(
        run_outcomes(&own, &roles).await,
        vec![RoundOutcome::Completed]
    );
    assert_eq!(own.rotation_status(), Vec::new());
    assert_eq!(rotating.mailbox().registration_version(), 2, "one new key");
    assert_eq!(
        put_with(&address, &old.mailbox_id(), old.write_key()).await,
        Answer::Denied
    );
}
