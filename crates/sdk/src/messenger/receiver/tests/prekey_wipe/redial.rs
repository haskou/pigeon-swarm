// SPDX-License-Identifier: AGPL-3.0-only
//! A receiver whose directory connection could not be dialled at its opening gets it from a later
//! dial, with everything that needs one: the list of a contact is fetched before its message is
//! named, the grant that came with it is kept, and the prekey step has its connection.

use super::{
    BlobSource, Bob, DAY, Duration, IntroDirectory, SECOND, TEXT, add_own_mailbox, current_pair,
    nothing_from, peer, public, retired_pair, short_of,
};
use crate::{linking::InboxOutcome, size_class::SizeClass, test_profile_net::address};

use super::{
    daily::{ROTATED, inbox, messenger},
    intro_directory::Asked,
};

/// How many dials of a directory connection `directory` got.
fn directory_dials(directory: &IntroDirectory) -> usize {
    let dials = directory.dials();
    dials
        .iter()
        .filter(|(class, _)| *class == "directory")
        .count()
}

#[tokio::test]
async fn after_a_daily_dial_a_message_is_named_from_the_fetched_list_and_its_grant_is_kept() {
    let mut bob = Bob::new().await;
    let alice = peer("alice", 1).await;
    add_own_mailbox(&alice.profile, b"public");
    alice.profile.accept_request_for_a_test(&bob.peer.id());
    bob.peer
        .profile
        .accept_contact_crypto(&alice.id(), &alice.identity_doc, &alice.device_list)
        .unwrap();
    bob.peer
        .profile
        .add_correspondent_crypto(&alice.id())
        .unwrap();
    let message = alice
        .first_message_for(&mut bob.peer, TEXT, SizeClass::MailboxPut)
        .await;
    // An open in which no node served the list of Alice yet.
    let bob = bob.reopened();
    let directory = IntroDirectory::default();
    directory.serve_list(*alice.id().as_bytes(), alice.device_list.clone());
    directory.set_down(true);
    let messenger = messenger(&bob, &directory);
    let mut receiver = inbox(&messenger).await;
    directory.set_down(false);
    bob.at(DAY);

    messenger.dial_missing_directory(&mut receiver).await;
    bob.node.put(BlobSource::Mailbox, message);
    let outcome = receiver.poll().await.unwrap();

    let Some(InboxOutcome::Message(text, _)) = outcome else {
        panic!("a message with its sender");
    };
    assert_eq!(text.as_slice(), TEXT);
    assert!(directory.asked().contains(&Asked::Record), "the list");
    let device = alice.remote();
    let grant = bob.peer.profile.held_grant(&device, &public()).unwrap();
    assert!(grant.is_some(), "the grant is kept");
}

#[tokio::test]
async fn a_missing_connection_is_dialled_once_a_day_and_the_step_then_runs_on_it() {
    let bob = Bob::new().await;
    let directory = IntroDirectory::default();
    directory.set_down(true);
    let messenger = messenger(&bob, &directory);
    let mut receiver = inbox(&messenger).await;
    // The time of a read, and the dials after it.
    for (after, dials) in [
        (Duration::ZERO, 1),
        (short_of(DAY, SECOND), 1),
        (DAY, 2),
        (short_of(DAY * 2, SECOND), 2),
        (ROTATED, 3),
    ] {
        bob.at(after);
        messenger.dial_missing_directory(&mut receiver).await;
        nothing_from(&mut receiver).await;
        assert_eq!(directory_dials(&directory), dials, "{after:?}");
    }
    assert_eq!(directory.asked(), [], "nothing was sent without one");
    let first = current_pair(&bob.peer.profile);
    assert_eq!(retired_pair(&bob.peer.profile), None, "nor rotated");

    directory.set_down(false);
    bob.at(ROTATED + DAY);
    messenger.dial_missing_directory(&mut receiver).await;
    nothing_from(&mut receiver).await;

    assert_eq!(directory.bundle_versions(), [2], "the new bundle left");
    assert_eq!(retired_pair(&bob.peer.profile), Some(first));
    bob.at(ROTATED + DAY * 2);
    messenger.dial_missing_directory(&mut receiver).await;
    assert_eq!(directory_dials(&directory), 4, "none while there is one");
    let nodes = directory.dials();
    let mut named = nodes.iter().filter(|(class, _)| *class == "directory");
    assert!(named.all(|(_, node)| *node == address(2)), "the intro node");
}
