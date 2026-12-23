// SPDX-License-Identifier: AGPL-3.0-only
//! What the retry of the grant-only messages sends again (ADR 0021 sections
//! 2.6.1 and 2.15; ADR 0025 row W8): nothing to a device whose message a node
//! took or refused at the version, and no request for the list of an account
//! that misses no message. Every message spends an intro ticket and stays in
//! the share of the sender, so a retry that began again would leave the later
//! correspondents refused. The queue is the product one, and all the runs of a
//! test share one messenger: a new one is the next open, which remembers
//! nothing.

use std::time::Duration;

use pigeon_crypto::mothers;

use super::{
    delivery::MESSAGES_WAIT,
    people::{Correspondent, PUBLIC, Rotating, outcomes, roles},
};
use crate::{
    error::{IntroSendError, SdkError, TransportError},
    identifiers::NetworkId as SdkNetworkId,
    messenger::{Messenger, RotationGrantDelivery, RotationRunReport, RoundOutcome},
    test_network::network,
    test_support::mesh::{Ask, Fetch, FetchAnswer, Mesh, MeshEvent},
};

const SIXTY_SECONDS: Duration = Duration::from_secs(60);

/// Two accepted correspondents of one device each, in the order a round takes
/// them (ascending by account), and a revoked sibling.
fn with_two_correspondents() -> (Rotating, [Correspondent; 2]) {
    let mut rotating = Rotating::new();
    let mut pair = [
        Correspondent::new(&rotating, mothers::provisioning_b(), 1),
        Correspondent::new(&rotating, mothers::provisioning_c(), 1),
    ];
    pair.sort_by_key(|correspondent| *correspondent.id().as_bytes());
    for correspondent in &pair {
        rotating.befriend(correspondent);
    }
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    (rotating, pair)
}

/// One run of the open `messenger` through the product queue.
async fn deliver(messenger: &Messenger<'_, Mesh>) -> Result<RotationRunReport, SdkError> {
    let queue = RotationGrantDelivery::new(messenger, &roles());
    messenger
        .run_due_rotations(&SdkNetworkId::from_proto(network(PUBLIC)), &roles(), &queue)
        .await
}

fn account(correspondent: &Correspondent) -> [u8; 32] {
    *correspondent.id().as_bytes()
}

/// How often the list of `correspondent` was asked for.
fn list_asks(rotating: &Rotating, correspondent: &Correspondent) -> usize {
    let wanted = Ask::List(account(correspondent));
    let asks = rotating.nodes.asks();
    asks.iter().filter(|(_, ask)| *ask == wanted).count()
}

/// How many messages were sent to device 1 of `correspondent`, taken or not.
fn sends_to(rotating: &Rotating, correspondent: &Correspondent) -> usize {
    let wanted = MeshEvent::IntroSent(account(correspondent), 1);
    let events = rotating.nodes.events();
    events.iter().filter(|event| **event == wanted).count()
}

const fn no_answer() -> Result<(), IntroSendError> {
    Err(IntroSendError::Transport(TransportError::TimedOut))
}

#[tokio::test]
async fn a_message_a_node_took_is_not_sent_again_at_the_retry() {
    let (rotating, [first, second]) = with_two_correspondents();
    let messenger = rotating.messenger();
    rotating.nodes.answer_intros([Ok(()), no_answer()]);
    assert_eq!(outcomes(&deliver(&messenger).await), vec![MESSAGES_WAIT]);
    let asked = [&first, &second].map(|peer| list_asks(&rotating, peer));

    rotating.scene.clock.advance(SIXTY_SECONDS);
    let retried = deliver(&messenger).await;

    assert_eq!(outcomes(&retried), vec![RoundOutcome::Completed]);
    assert_eq!(rotating.nodes.intro_attempts(), 3);
    assert_eq!(
        rotating.nodes.intro_recipients(),
        vec![(account(&first), 1), (account(&second), 1)],
        "one blob for each"
    );
    assert_eq!(
        [&first, &second].map(|peer| list_asks(&rotating, peer)),
        [asked[0], asked[1] + 1],
        "only the list of the account that misses a message"
    );
}

#[tokio::test]
async fn a_device_a_node_refused_is_not_asked_for_again_at_the_retry() {
    let (rotating, [first, second]) = with_two_correspondents();
    let messenger = rotating.messenger();
    rotating
        .nodes
        .answer_intros([Err(IntroSendError::TicketRefused), no_answer()]);
    assert_eq!(outcomes(&deliver(&messenger).await), vec![MESSAGES_WAIT]);
    let asked = [&first, &second].map(|peer| list_asks(&rotating, peer));

    rotating.scene.clock.advance(SIXTY_SECONDS);
    let retried = deliver(&messenger).await;

    assert_eq!(outcomes(&retried), vec![RoundOutcome::Completed]);
    assert_eq!(sends_to(&rotating, &first), 1, "one try, as in one attempt");
    assert_eq!(sends_to(&rotating, &second), 2);
    assert_eq!(
        [&first, &second].map(|peer| list_asks(&rotating, peer)),
        [asked[0], asked[1] + 1]
    );
}

#[tokio::test]
async fn a_list_that_gets_no_answer_does_not_hold_the_messages_collected_before_it() {
    let (rotating, [first, second]) = with_two_correspondents();
    let messenger = rotating.messenger();
    rotating
        .nodes
        .answer_fetch(account(&second), Fetch::DeviceList, FetchAnswer::Silence);

    assert_eq!(outcomes(&deliver(&messenger).await), vec![MESSAGES_WAIT]);

    assert_eq!(
        rotating.nodes.intro_recipients(),
        vec![(account(&first), 1)],
        "delivered at the first attempt"
    );
    rotating.scene.clock.advance(SIXTY_SECONDS);
    assert_eq!(
        outcomes(&deliver(&messenger).await),
        vec![RoundOutcome::Completed]
    );
    assert_eq!(
        rotating.nodes.intro_recipients(),
        vec![(account(&first), 1), (account(&second), 1)]
    );
}

/// The first round serves one device at version 2; the round after it makes
/// version 3, whose grant is another one, and serves both. Nothing is left for
/// the first round then.
#[tokio::test]
async fn a_later_version_sends_to_every_device_again() {
    let (mut rotating, [first, second]) = with_two_correspondents();
    assert_eq!(rotating.links(), vec![None], "the first round is sealed");
    rotating.revoke_a_sibling();
    rotating.pass_every_deadline();
    let messenger = rotating.messenger();
    rotating.nodes.answer_intros([Ok(()), no_answer()]);

    let both = deliver(&messenger).await;

    assert_eq!(
        outcomes(&both),
        vec![MESSAGES_WAIT, RoundOutcome::Completed]
    );
    assert_eq!(rotating.nodes.registrations_sent(), vec![2, 3]);
    assert_eq!(
        rotating.nodes.intro_recipients(),
        vec![
            (account(&first), 1),
            (account(&first), 1),
            (account(&second), 1)
        ]
    );
    rotating.scene.clock.advance(SIXTY_SECONDS);
    assert_eq!(
        outcomes(&deliver(&messenger).await),
        vec![RoundOutcome::Completed]
    );
    assert_eq!(rotating.nodes.intro_attempts(), 4, "nothing more is sent");
    assert_eq!(rotating.nodes.registrations_sent(), vec![2, 3]);
}

/// The memory is of one open: a new messenger sends to every device.
#[tokio::test]
async fn the_next_open_remembers_no_delivery() {
    let (rotating, [first, second]) = with_two_correspondents();
    rotating.nodes.answer_intros([Ok(()), no_answer()]);
    assert_eq!(
        outcomes(&deliver(&rotating.messenger()).await),
        vec![MESSAGES_WAIT]
    );

    let next_open = deliver(&rotating.messenger()).await;

    assert_eq!(outcomes(&next_open), vec![RoundOutcome::Completed]);
    assert_eq!(sends_to(&rotating, &first), 2);
    assert_eq!(sends_to(&rotating, &second), 2);
}
