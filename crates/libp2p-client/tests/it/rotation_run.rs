// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device revoke rotation against the real `pigeon-node` binary over
//! TCP on the loopback address (spec section 4.5.7; rows W3, W5 and W8 of
//! section 3.2.1; ADR 0021 section 2.6). Device A of a new account, made the
//! way F01 makes it, and an accepted correspondent B (each added the other's
//! card, as the user does, and B read one text of A, so it holds the grant of
//! version 1). A sees a list that adds a sibling and then one that
//! revokes it, both published at the node and observed by A, which draws the
//! deadline of the rotation; the wall clock of A's profile then moves past
//! every deadline. One run of the rotation registers version 2 of A's mailbox
//! at the node with a new write key, and B reads, from its intro queue, the
//! grant of that version. A lost answer of the node to that registration is
//! sent again as the same bytes after 60 s (the retry of rows W6 and W7); only
//! the next open, which no longer has those bytes, resumes at one further
//! version. A node that is down at the deadline gets the new key from the same
//! open, once it is back. A contact at another node is told there, and its next
//! text arrives by `Put`, also when the first message to it is lost and it has
//! to write to A first; somebody A only added is told nothing.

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
    InboxOutcome, Messenger, NodeRoles, Profile, Receiver, RotationRetryCause,
    messenger::{Delivery, MIN_RECEIVE_POLL_INTERVAL, PendingStep, RoundOutcome, RoundReport},
    port::{DirectoryConnector, NodeConnector},
};

use crate::support::contact::Contact;
use crate::support::faulty::{FaultPlan, Faulty, Op, Rule};
use crate::support::rotating::{PAST_EVERY_DEADLINE, Rotating};
use crate::support::{
    control_of, kept_versions, networks::network, node_process::NodeProcess,
    recording_connector::Recording, relay_records, text_of,
};

mod crash_points;
use crash_points::{Answer, put_with};

const PASSWORD: &str = "rotation run test password";
const FIRST_TEXT: &[u8] = b"before the removal";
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
    // Both open their inboxes (version 1 of A's mailbox is registered), and B
    // reads a text of A.
    let mut own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &roles).await.unwrap();
    write_to(
        &own,
        &mut own_inbox,
        (&other, &correspondent.profile, &mut other_inbox),
        &roles,
    )
    .await;
    assert_eq!(
        kept_versions(&correspondent.profile, &rotating.mailbox()),
        vec![1],
        "the correspondent holds the grant of the first version"
    );
    rotating.revoke_a_listed_device(&address, 2).await;
    let before = rotating.mailbox();
    assert_eq!(before.registration_version(), 1);
    let first_key = MailboxWriteKey::public_key(before.write_key()).unwrap();
    rotating.clock.advance(PAST_EVERY_DEADLINE);

    let report = own.run_due_rotations(&network(), &roles).await.unwrap();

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

/// A device that a test writes to: its messenger, its profile and its inbox.
type Reads<'test, 'profile, C> = (
    &'test Messenger<'profile, C>,
    &'test Profile,
    &'test mut InboxOf<'profile, C>,
);
/// The inbox a messenger over the connector `C` opens.
type InboxOf<'profile, C> =
    Receiver<'profile, <C as NodeConnector>::Own, <C as NodeConnector>::Outbound>;

/// `from` and the reader add the other's card, as the user does, and the reader reads one text of
/// `from`: it holds the grant of the mailbox of `from` from then on. All use the nodes of `roles`.
async fn write_to<'from, A, B>(
    from: &Messenger<'from, A>,
    inbox: &mut InboxOf<'from, A>,
    reader: Reads<'_, '_, B>,
    roles: &NodeRoles,
) where
    A: NodeConnector + DirectoryConnector,
    B: NodeConnector + DirectoryConnector,
{
    let (to, profile, to_inbox) = reader;
    let card = to
        .contact_card(&pigeon_sdk::NetworkId::public(), roles)
        .await
        .unwrap();
    from.add_contact(&pigeon_sdk::NetworkId::public(), &card)
        .await
        .unwrap();
    to.add_contact(
        &pigeon_sdk::NetworkId::public(),
        &from
            .contact_card(&pigeon_sdk::NetworkId::public(), roles)
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    from.send(inbox, &card, &network(), FIRST_TEXT)
        .await
        .unwrap();
    assert_eq!(text_of(profile, to_inbox).await, FIRST_TEXT);
}

/// One run of the rotation of `messenger`: how each round ended.
async fn run_outcomes<C: NodeConnector + DirectoryConnector>(
    messenger: &Messenger<'_, C>,
    roles: &NodeRoles,
) -> Vec<RoundOutcome> {
    let report = messenger
        .run_due_rotations(&network(), roles)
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
    let mut own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &roles).await.unwrap();
    write_to(
        &own,
        &mut own_inbox,
        (&other, &correspondent.profile, &mut other_inbox),
        &roles,
    )
    .await;
    rotating.revoke_a_listed_device(&address, 2).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);

    lose_the_next_registration_answer(&plan);
    let lost = own.run_due_rotations(&network(), &roles).await.unwrap();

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
    drop((own_inbox, next_open));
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
    let restarted = own.run_due_rotations(&network(), roles).await.unwrap();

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
    let retry_clock = ManualClock::at_unix_secs(unix_now());
    let own = Messenger::new(connector, &rotating.profile, Arc::new(retry_clock.clone())).unwrap();
    let other = Messenger::new(
        crate::support::connector(),
        &correspondent.profile,
        Arc::new(SystemClock),
    )
    .unwrap();
    let mut own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &roles).await.unwrap();
    write_to(
        &own,
        &mut own_inbox,
        (&other, &correspondent.profile, &mut other_inbox),
        &roles,
    )
    .await;
    rotating.revoke_a_listed_device(&address, 2).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);

    lose_the_next_registration_answer(&plan);
    let lost = own.run_due_rotations(&network(), &roles).await.unwrap();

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
    drop(own_inbox);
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

/// The contact got one text, never wrote back, and reads its messages at a node of its own. Without
/// the message its next text would go to the mailbox with the old key, which the node denies.
#[tokio::test(flavor = "multi_thread")]
async fn a_contact_at_another_node_that_never_wrote_back_is_told_and_its_next_text_is_put() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (_other_node, other_address) = NodeProcess::busy_identities_and_mailboxes();
    let [roles, other_roles] =
        [&address, &other_address].map(|at| NodeRoles::choose(std::slice::from_ref(at)).unwrap());
    let rotating = Rotating::published_at(&address, PASSWORD).await;
    let correspondent = Contact::published_at(&other_address).await;
    let clock = Arc::new(SystemClock);
    let own = Messenger::new(crate::support::connector(), &rotating.profile, clock).unwrap();
    let clock = Arc::new(SystemClock);
    let other = Messenger::new(crate::support::connector(), &correspondent.profile, clock).unwrap();
    let mut own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &other_roles).await.unwrap();
    let [own_card, card] = [
        own.contact_card(&pigeon_sdk::NetworkId::public(), &roles)
            .await
            .unwrap(),
        other
            .contact_card(&pigeon_sdk::NetworkId::public(), &other_roles)
            .await
            .unwrap(),
    ];
    own.add_contact(&pigeon_sdk::NetworkId::public(), &card)
        .await
        .unwrap();
    other
        .add_contact(&pigeon_sdk::NetworkId::public(), &own_card)
        .await
        .unwrap();
    own.send(&mut own_inbox, &card, &network(), FIRST_TEXT)
        .await
        .unwrap();
    // The contact keeps a first grant only after its own node confirmed the device that sent it.
    let account = *rotating.account_id.as_bytes();
    relay_records(&address, &other_address, account).await;
    let read = text_of(&correspondent.profile, &mut other_inbox).await;
    assert_eq!(read, FIRST_TEXT);
    let others_mailbox = correspondent.profile.mailbox_for_test(&network());
    let others_mailbox = others_mailbox.unwrap().unwrap();
    let held = kept_versions(&rotating.profile, &others_mailbox);
    assert_eq!(held, Vec::<u64>::new(), "no grant of the contact is held");
    let kept = kept_versions(&correspondent.profile, &rotating.mailbox());
    assert_eq!(kept, vec![1], "the contact holds the grant of the text");
    rotating.revoke_a_listed_device(&address, 2).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);

    let outcomes = run_outcomes(&own, &roles).await;

    assert_eq!(outcomes, vec![RoundOutcome::Completed]);
    control_of(&mut other_inbox).await;
    let kept = kept_versions(&correspondent.profile, &rotating.mailbox());
    assert_eq!(kept, vec![2]);
    let answer = b"after the removal";
    let sent = other
        .send(&mut other_inbox, &own_card, &network(), answer)
        .await
        .unwrap();
    assert!(matches!(sent.devices(), [(_, Delivery::Put)]), "{sent:?}");
    assert_eq!(text_of(&rotating.profile, &mut own_inbox).await, answer);
}

/// Longer than an acknowledgement waits for a text to go with.
const PAST_THE_WAIT_OF_AN_ACKNOWLEDGEMENT: Duration = Duration::from_secs(31);

fn unix_now() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    now.unwrap().as_secs()
}

/// The message with the new grant expired in the queue of the contact, which here is a message that
/// never got there. The node of A does not take an answer for the device of the contact either.
#[tokio::test(flavor = "multi_thread")]
async fn a_contact_at_another_node_that_lost_its_grant_gets_it_back_by_writing_to_us() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (_other_node, other_address) = NodeProcess::busy_identities_and_mailboxes();
    let [roles, other_roles] =
        [&address, &other_address].map(|at| NodeRoles::choose(std::slice::from_ref(at)).unwrap());
    let rotating = Rotating::published_at(&address, PASSWORD).await;
    let correspondent = Contact::published_at(&other_address).await;
    let net = Recording::new();
    let own_clock = ManualClock::at_unix_secs(unix_now());
    let own = Messenger::new(net.clone(), &rotating.profile, Arc::new(own_clock.clone())).unwrap();
    let clock = Arc::new(SystemClock);
    let other = Messenger::new(crate::support::connector(), &correspondent.profile, clock).unwrap();
    let mut own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &other_roles).await.unwrap();
    let own_card = own
        .contact_card(&pigeon_sdk::NetworkId::public(), &roles)
        .await
        .unwrap();
    let card = other
        .contact_card(&pigeon_sdk::NetworkId::public(), &other_roles)
        .await
        .unwrap();
    own.add_contact(&pigeon_sdk::NetworkId::public(), &card)
        .await
        .unwrap();
    other
        .add_contact(&pigeon_sdk::NetworkId::public(), &own_card)
        .await
        .unwrap();
    own.send(&mut own_inbox, &card, &network(), FIRST_TEXT)
        .await
        .unwrap();
    relay_records(&address, &other_address, *rotating.account_id.as_bytes()).await;
    let read = text_of(&correspondent.profile, &mut other_inbox).await;
    assert_eq!(read, FIRST_TEXT);
    rotating.revoke_a_listed_device(&address, 2).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);
    net.hold_intros();
    let outcomes = run_outcomes(&own, &roles).await;
    assert_eq!(outcomes, vec![RoundOutcome::Completed]);
    assert_eq!(net.take_held_intros().len(), 1, "the grant of version 2");
    net.pass_intros();
    let kept = || kept_versions(&correspondent.profile, &rotating.mailbox());
    assert_eq!(kept(), vec![1], "the key that the node of A denies now");

    let first = b"with the old key";
    let sent = other
        .send(&mut other_inbox, &own_card, &network(), first)
        .await
        .unwrap();
    assert!(matches!(sent.devices(), [(_, Delivery::Intro)]), "{sent:?}");
    assert_eq!(text_of(&rotating.profile, &mut own_inbox).await, first);
    // The acknowledgement of the text goes first, and carries no grant.
    own_clock.advance(PAST_THE_WAIT_OF_AN_ACKNOWLEDGEMENT);
    let (account, network_id) = (&correspondent.account_id, network());
    let left = own.resend_queued(&mut own_inbox, account, &card, &network_id);
    assert_eq!(left.await.unwrap().sent(), 1);
    assert_eq!(run_outcomes(&own, &roles).await, Vec::new(), "no new key");

    while kept() != [2] {
        control_of(&mut other_inbox).await;
    }
    let answer = b"with the new key";
    let sent = other
        .send(&mut other_inbox, &own_card, &network(), answer)
        .await
        .unwrap();
    assert!(matches!(sent.devices(), [(_, Delivery::Put)]), "{sent:?}");
    assert_eq!(text_of(&rotating.profile, &mut own_inbox).await, answer);
}

/// Nothing of the mailbox ever went to this contact, so a message would only tell it, and the node,
/// that a device of this account was removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_contact_that_was_only_added_is_told_nothing_of_a_rotation() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = NodeRoles::choose(std::slice::from_ref(&address)).unwrap();
    let rotating = Rotating::published_at(&address, PASSWORD).await;
    let correspondent = Contact::published_at(&address).await;
    let clock = Arc::new(SystemClock);
    let own = Messenger::new(crate::support::connector(), &rotating.profile, clock).unwrap();
    let clock = Arc::new(SystemClock);
    let other = Messenger::new(crate::support::connector(), &correspondent.profile, clock).unwrap();
    let _own_inbox = own.publish_inbox(&network(), &roles).await.unwrap();
    let mut other_inbox = other.publish_inbox(&network(), &roles).await.unwrap();
    let card = other
        .contact_card(&pigeon_sdk::NetworkId::public(), &roles)
        .await
        .unwrap();
    own.add_contact(&pigeon_sdk::NetworkId::public(), &card)
        .await
        .unwrap();
    let own_card = own
        .contact_card(&pigeon_sdk::NetworkId::public(), &roles)
        .await
        .unwrap();
    other
        .add_contact(&pigeon_sdk::NetworkId::public(), &own_card)
        .await
        .unwrap();
    rotating.revoke_a_listed_device(&address, 2).await;
    rotating.clock.advance(PAST_EVERY_DEADLINE);

    let outcomes = run_outcomes(&own, &roles).await;

    assert_eq!(outcomes, vec![RoundOutcome::Completed]);
    assert!(other_inbox.poll().await.unwrap().is_none(), "no message");
    let kept = kept_versions(&correspondent.profile, &rotating.mailbox());
    assert_eq!(kept, Vec::<u64>::new());
}
