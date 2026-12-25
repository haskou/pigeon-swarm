// SPDX-License-Identifier: AGPL-3.0-only
//! Two due rounds of one mailbox each reach their own version with their own new write key, in
//! stored order, in one run; a round that waits for its registration holds the later rounds of its
//! mailbox and no other mailbox (spec section 4.5.7; row W5 of section 3.2.1).

use pigeon_crypto::mailbox_write_key::{MailboxWriteKey, MailboxWritePublicKey};

use super::{
    AFTER_EVERY_DEADLINE, SEED_B, due_scene,
    mesh::Mesh,
    outcomes,
    pacing::run_on,
    scene::{Scene, two_node_roles},
};
use crate::{
    error::{IntroSendError, TransportError},
    identifiers::NetworkId as SdkNetworkId,
    messenger::{Messenger, PendingStep, RoundOutcome},
    profile::test_mailboxes::add_own_mailbox,
    registration::RotationRetryCause,
    test_network::network,
};

const WAITS: RoundOutcome = RoundOutcome::Pending(PendingStep::Registration);

/// A device with two rounds of its mailbox that are both due: the first was handed out (sealed)
/// before the second revocation was learned.
fn two_due_rounds() -> Scene {
    let mut scene = due_scene();
    assert_eq!(scene.rotated_versions(), vec![None], "sealed");
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    assert_eq!(scene.rotated_versions(), vec![None, None], "two due rounds");
    scene
}

fn write_key(scene: &Scene) -> MailboxWritePublicKey {
    MailboxWriteKey::public_key(scene.mailbox().write_key()).unwrap()
}

#[tokio::test]
async fn two_due_rounds_of_one_mailbox_register_two_versions_and_the_contact_is_told_of_the_last() {
    let scene = two_due_rounds();
    let first_key = write_key(&scene);

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed; 2]);
    assert_eq!(scene.mesh.registrations_sent(), vec![2, 3]);
    assert_eq!(scene.mailbox().registration_version(), 3);
    assert_ne!(write_key(&scene), first_key, "a new key");
    assert_eq!(scene.rotated_versions(), Vec::new(), "both rounds are gone");
    assert_eq!(scene.told(), vec![(scene.correspondents[0].bytes(), 1)]);
}

#[tokio::test]
async fn a_round_that_waits_for_its_registration_holds_the_later_round_of_its_mailbox() {
    let scene = two_due_rounds();
    scene.mesh.take_class_u_down();

    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![WAITS, WAITS]);
    assert_eq!(
        scene.mailbox().registration_version(),
        2,
        "only the first round made its key"
    );
    assert_eq!(
        scene.rotated_versions(),
        vec![Some(2), None],
        "the held round is not linked"
    );
    let version_two_key = write_key(&scene);

    scene.mesh.bring_class_u_up();
    let run = scene.run().await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed; 2]);
    assert_eq!(scene.mesh.registrations_sent(), vec![2, 3]);
    assert_eq!(scene.mailbox().registration_version(), 3);
    assert_ne!(
        write_key(&scene),
        version_two_key,
        "the second round has its own key"
    );
}

/// The network of the second own mailbox of these tests; it stands after `public`.
const SECOND: &[u8] = b"second";

/// What `messenger` shows of what waits: network and cause, in order.
fn shown(messenger: &Messenger<'_, Mesh>) -> Vec<(SdkNetworkId, RotationRetryCause)> {
    messenger
        .rotation_status()
        .iter()
        .map(|rotation| (rotation.network().clone(), rotation.cause()))
        .collect()
}

fn network_id(name: &[u8]) -> SdkNetworkId {
    SdkNetworkId::from_proto(network(name))
}

/// A due round in `public` and one in `second`.
fn due_in_two_networks() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    add_own_mailbox(&scene.profile, SECOND);
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    scene
}

/// The two runs share one messenger, so they share its waits.
#[tokio::test]
async fn a_round_that_waits_in_one_network_does_not_hold_the_round_of_another_network() {
    let scene = due_in_two_networks();
    let messenger = scene.messenger();
    let roles = two_node_roles();
    scene.mesh.take_class_u_down();
    let waiting = messenger
        .run_due_rotations(&network_id(b"public"), &roles)
        .await;
    scene.mesh.bring_class_u_up();

    let other = messenger
        .run_due_rotations(&network_id(SECOND), &roles)
        .await;

    assert_eq!(outcomes(&waiting), vec![WAITS]);
    assert_eq!(outcomes(&other), vec![RoundOutcome::Completed]);
    assert_eq!(
        shown(&messenger),
        vec![(network_id(b"public"), RotationRetryCause::NoAnswer)],
        "the run in one network leaves the wait of the other"
    );
}

#[tokio::test]
async fn the_status_is_ascending_by_network() {
    let scene = due_in_two_networks();
    scene.mesh.take_directory_down();
    let messenger = scene.messenger();
    let roles = two_node_roles();
    let no_answer = Err(TransportError::TimedOut);
    scene.mesh.answer_registrations([no_answer, Ok(())]);

    for name in [SECOND, b"public".as_slice()] {
        messenger
            .run_due_rotations(&network_id(name), &roles)
            .await
            .unwrap();
    }

    assert_eq!(
        shown(&messenger),
        vec![
            (network_id(b"public"), RotationRetryCause::GrantMessages),
            (network_id(SECOND), RotationRetryCause::NoAnswer),
        ]
    );
}

/// The contacts of the first round are asked for again while the second one waits for the node of
/// the mailbox, and each has a wait of its own. The registration comes first.
#[tokio::test]
async fn the_contacts_and_a_later_registration_wait_each_on_their_own_schedule() {
    let mut scene = due_scene();
    let (_key, later) = scene.sign_a_revocation();
    let no_ticket = Err::<(), _>(IntroSendError::TicketRefused);
    scene.mesh.answer_intros([no_ticket]);
    let messenger = scene.messenger();
    run_on(&scene, &messenger).await.unwrap();
    assert_eq!(
        scene.armed_contacts(),
        vec![scene.correspondents[0].bytes()]
    );

    for list in &later {
        scene.observe_own_list(list);
    }
    scene.advance(AFTER_EVERY_DEADLINE);
    scene.mesh.take_class_u_down();
    let run = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&run), vec![WAITS]);
    let public = network_id(b"public");
    assert_eq!(
        shown(&messenger),
        vec![(public, RotationRetryCause::NoAnswer)]
    );
    assert_eq!(scene.told(), Vec::new(), "no grant names a node now");

    scene.mesh.bring_class_u_up();
    scene.advance(std::time::Duration::from_mins(1));
    let run = run_on(&scene, &messenger).await;

    assert_eq!(outcomes(&run), vec![RoundOutcome::Completed]);
    assert_eq!(scene.told(), vec![(scene.correspondents[0].bytes(), 1)]);
    assert_eq!(shown(&messenger), Vec::new());
}
