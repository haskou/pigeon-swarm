// SPDX-License-Identifier: AGPL-3.0-only
//! The operations that need no node to answer: each one reaches the owner thread, runs on the
//! receiver or the messenger it names, and returns what that call returns. The operations that
//! talk to a real node are checked against expected values in
//! `crates/libp2p-client/tests/it/handle.rs`.

use std::time::Duration;

use super::{
    fixture::{Home, network, roles, split_roles, start, within},
    net::Script,
};
use crate::{
    error::{SdkError, TransportError},
    handle::{Handle, HandleError, ReceiverId},
    messenger::{MIN_RECEIVE_POLL_INTERVAL, RotationRunReport},
};
use pigeon_crypto::mailbox_write_proof::BlobDigest;

const A_SHORT_WAIT: Duration = Duration::from_millis(50);

/// A handle with one receiver in `public` on a node that answers at once.
async fn with_receiver(script: &std::sync::Arc<Script>) -> (Home, Handle, ReceiverId) {
    let home = Home::new();
    let handle = start(&home, script).await;
    let receiver = handle
        .publish_inbox(&network(b"public"), &roles())
        .await
        .unwrap();
    (home, handle, receiver)
}

#[tokio::test]
async fn poll_finds_nothing_in_an_empty_mailbox_and_reads_it_once() {
    within(async {
        let script = Script::new();
        let (_home, handle, receiver) = with_receiver(&script).await;

        let polled = within(handle.poll(receiver)).await;

        assert!(matches!(polled, Ok(None)));
        assert_eq!(
            Script::count(&script.fetches),
            1,
            "one read of the own mailbox"
        );
    })
    .await;
}

#[tokio::test]
async fn poll_linking_finds_no_reply_in_an_empty_mailbox() {
    within(async {
        let script = Script::new();
        let (_home, handle, receiver) = with_receiver(&script).await;

        let polled = within(handle.poll_linking(receiver)).await;

        assert!(matches!(polled, Ok(None)));
        assert_eq!(Script::count(&script.fetches), 1);
    })
    .await;
}

#[tokio::test]
async fn receive_gives_the_error_of_the_receiver_when_nothing_arrives() {
    within(async {
        let script = Script::new();
        let (_home, handle, receiver) = with_receiver(&script).await;

        let outcome =
            within(handle.receive(receiver, A_SHORT_WAIT, MIN_RECEIVE_POLL_INTERVAL)).await;

        assert!(
            matches!(outcome, Err(HandleError::Sdk(SdkError::NothingReceived))),
            "the same error `Receiver::receive` gives at its timeout: {:?}",
            outcome.as_ref().err()
        );
    })
    .await;
}

#[tokio::test]
async fn receive_below_the_poll_floor_is_refused_as_the_receiver_refuses_it() {
    within(async {
        let script = Script::new();
        let (_home, handle, receiver) = with_receiver(&script).await;

        let outcome = within(handle.receive(receiver, A_SHORT_WAIT, Duration::ZERO)).await;

        assert!(matches!(
            outcome,
            Err(HandleError::Sdk(SdkError::PollIntervalBelowFloor { .. }))
        ));
        assert_eq!(Script::count(&script.fetches), 0, "refused before any read");
    })
    .await;
}

#[tokio::test]
async fn the_last_error_of_each_source_is_the_one_its_read_failed_with() {
    within(async {
        let script = Script::new();
        let (_home, handle, receiver) = with_receiver(&script).await;
        assert!(matches!(
            within(handle.last_mailbox_error(receiver)).await,
            Ok(None)
        ));
        assert!(matches!(
            within(handle.last_intro_error(receiver)).await,
            Ok(None)
        ));

        script.fail_mailbox_reads();
        assert!(
            matches!(within(handle.poll(receiver)).await, Ok(None)),
            "the intro read answered"
        );
        let mailbox = within(handle.last_mailbox_error(receiver)).await;
        let intro = within(handle.last_intro_error(receiver)).await;
        assert!(
            matches!(mailbox, Ok(Some(TransportError::TimedOut))),
            "{mailbox:?}"
        );
        assert!(matches!(intro, Ok(None)), "{intro:?}");

        script.fail_intro_reads();
        let both = within(handle.poll(receiver)).await;
        assert!(
            matches!(
                both,
                Err(HandleError::Sdk(SdkError::Transport(
                    TransportError::TimedOut
                )))
            ),
            "both sources failed: {:?}",
            both.as_ref().err()
        );
        let intro = within(handle.last_intro_error(receiver)).await;
        assert!(
            matches!(intro, Ok(Some(TransportError::TimedOut))),
            "{intro:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn a_poll_confirms_a_blob_that_can_never_open_and_confirm_delivered_has_nothing_left() {
    within(async {
        let script = Script::new();
        let (_home, handle, receiver) = with_receiver(&script).await;
        let blob = vec![0x5a; 40];
        script.serve_blob(blob.clone());

        let polled = within(handle.poll(receiver)).await;

        assert!(matches!(polled, Ok(None)), "nothing opens");
        assert_eq!(
            *script.confirmed.lock().unwrap(),
            vec![*BlobDigest::of(&blob).as_bytes()],
            "the poll confirmed the one blob it classed"
        );
        assert!(within(handle.confirm_delivered(receiver)).await.is_ok());
        assert_eq!(
            script.confirmed.lock().unwrap().len(),
            1,
            "confirm_delivered had nothing more to confirm"
        );
    })
    .await;
}

#[tokio::test]
async fn an_operation_on_a_receiver_that_does_not_exist_names_nothing() {
    within(async {
        let script = Script::new();
        let (_home, handle, receiver) = with_receiver(&script).await;
        within(handle.close_receiver(receiver)).await.unwrap();

        for refused in [
            within(handle.poll(receiver)).await.map(drop),
            within(handle.poll_linking(receiver)).await.map(drop),
            within(handle.confirm_delivered(receiver)).await,
            within(handle.last_mailbox_error(receiver)).await.map(drop),
            within(handle.last_intro_error(receiver)).await.map(drop),
        ] {
            assert!(
                matches!(refused, Err(HandleError::UnknownReceiver)),
                "{refused:?}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn rotation_status_lists_no_rotation_on_a_fresh_profile() {
    within(async {
        let script = Script::new();
        let (_home, handle, _receiver) = with_receiver(&script).await;

        assert_eq!(within(handle.rotation_status()).await.unwrap().len(), 0);
    })
    .await;
}

#[tokio::test]
async fn run_due_rotations_finds_no_round_due_on_a_fresh_profile() {
    within(async {
        let script = Script::new();
        let (_home, handle, _receiver) = with_receiver(&script).await;

        let report = within(handle.run_due_rotations(&network(b"public"), &roles()))
            .await
            .unwrap();

        assert_eq!(report, RotationRunReport::default());
    })
    .await;
}

#[tokio::test]
async fn a_profile_that_is_not_linking_has_no_linking_status_and_cancelling_is_a_no_op() {
    within(async {
        let script = Script::new();
        let (_home, handle, _receiver) = with_receiver(&script).await;

        assert!(within(handle.linking_status()).await.unwrap().is_none());
        assert!(within(handle.cancel_linking()).await.is_ok());
        assert!(within(handle.linking_status()).await.unwrap().is_none());
    })
    .await;
}

#[tokio::test]
async fn add_contact_confirm_senders_and_accept_answer_with_the_error_of_the_messenger() {
    within(async {
        let script = Script::new();
        let (_home, handle, receiver) = with_receiver(&script).await;
        let card = handle.contact_card(&split_roles()).await.unwrap();
        script.refuse_directory();

        let added = handle.add_contact(&card).await;
        let confirmed = handle.confirm_senders(&card).await;
        let accepted = handle.accept(receiver, &card, &network(b"public")).await;

        assert!(
            matches!(added, Err(HandleError::Sdk(_))),
            "a refused directory is the error of the messenger, not a closed handle"
        );
        assert!(matches!(confirmed, Err(HandleError::Sdk(_))));
        assert!(matches!(accepted, Err(HandleError::Sdk(_))), "{accepted:?}");
        assert!(
            !script.dialled_at("directory").is_empty(),
            "the calls asked the directory"
        );
    })
    .await;
}
