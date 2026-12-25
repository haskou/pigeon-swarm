// SPDX-License-Identifier: AGPL-3.0-only
//! The operations that need no node to answer: each one reaches the owner thread, runs on the
//! receiver or the messenger it names, and returns what that call returns. The operations that
//! talk to a real node are checked against expected values in
//! `crates/libp2p-client/tests/it/handle.rs`.

use std::time::Duration;

use super::{
    fixture::{Home, network, roles, split_roles, start, until, within},
    net::Script,
};
use crate::{
    ContactTrust, SourceRead,
    error::{SdkError, SeedCause, TransportError, TrustError},
    handle::{
        Handle, HandleError, MAX_RECEIVE_WAIT, PaperSeedCheck, ReceiverId, TypedSafetyNumber,
        TypedSeed,
    },
    identifiers::AccountId,
    messenger::{MIN_RECEIVE_POLL_INTERVAL, RotationRunReport},
    test_profile_net::{Peer, Served},
};
use pigeon_crypto::{error::SeedError, mailbox_write_proof::BlobDigest, mothers};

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

/// The program calls receive again and again with a short window; a request may wait 30 seconds. So
/// the window cuts each read of a node that never answers, and none ends with an error.
#[tokio::test]
async fn a_node_that_never_answers_a_read_is_told_from_one_that_does() {
    within(async {
        let script = Script::new();
        let (_home, handle, receiver) = with_receiver(&script).await;
        let new = within(handle.inbox_reads(receiver)).await.unwrap();
        assert_eq!(new.mailbox(), &SourceRead::NotRead);
        assert_eq!(new.intro_queue(), &SourceRead::NotRead);
        within(handle.poll(receiver)).await.unwrap();
        let working = within(handle.inbox_reads(receiver)).await.unwrap();
        assert_eq!(working.mailbox(), &SourceRead::Answered);
        assert_eq!(working.intro_queue(), &SourceRead::Answered);

        script.hold_fetches();
        let outcome =
            within(handle.receive(receiver, A_SHORT_WAIT, MIN_RECEIVE_POLL_INTERVAL)).await;

        assert!(matches!(
            outcome,
            Err(HandleError::Sdk(SdkError::NothingReceived))
        ));
        assert!(matches!(
            within(handle.last_mailbox_error(receiver)).await,
            Ok(None)
        ));
        let silent = within(handle.inbox_reads(receiver)).await.unwrap();
        assert!(
            matches!(silent.mailbox(), SourceRead::NoAnswer { waited } if *waited >= A_SHORT_WAIT),
            "{silent:?}"
        );
        assert_eq!(
            silent.intro_queue(),
            &SourceRead::Answered,
            "the round did not reach the queue"
        );
    })
    .await;
}

/// The program drops its receive when the user asks for something, before the window is over: that
/// is no fault of the node, however often it happens.
#[tokio::test]
async fn a_receive_that_is_dropped_for_another_command_says_nothing_about_the_node() {
    within(async {
        let script = Script::new();
        let (_home, handle, receiver) = with_receiver(&script).await;
        script.hold_fetches();
        for reads in 1..=3 {
            let receive = handle.receive(receiver, MAX_RECEIVE_WAIT, MIN_RECEIVE_POLL_INTERVAL);
            until(|| Script::count(&script.fetches) == reads).await;
            drop(receive);

            within(handle.rotation_status()).await.unwrap();

            let left = within(handle.inbox_reads(receiver)).await.unwrap();
            assert_eq!(left.mailbox(), &SourceRead::NotRead);
        }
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
            within(handle.inbox_reads(receiver)).await.map(drop),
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

/// What the profile of `home` gives for `contact` called directly, before any handle opens it: the
/// account, the trust state, the number and the refusal of a reconfirm.
struct Direct {
    account: AccountId,
    trust: ContactTrust,
    number: crate::SafetyNumber,
    reconfirm: Result<(), TrustError>,
}

/// A home whose profile already holds `contact`, and what the direct calls give for it.
fn home_holding(contact: &Peer) -> (Home, Direct) {
    let home = Home::new();
    let profile = home.opener()().unwrap();
    let Served {
        identity_doc: doc,
        device_list: list,
    } = contact.served(1);
    profile
        .accept_contact_crypto(&contact.account_id(), &doc, &list)
        .unwrap();
    let (own, account) = (
        profile.device_account().unwrap(),
        AccountId::from_crypto(contact.account_id()),
    );
    let direct = Direct {
        trust: profile.contact_trust(&account).unwrap(),
        number: profile.contact_safety_number(&own, &account).unwrap(),
        reconfirm: profile.reconfirm_contact(&own, &account, "0"),
        account,
    };
    (home, direct)
}

fn bob() -> Peer {
    Peer::new(pigeon_crypto::mothers::provisioning_b())
}

#[tokio::test]
async fn each_trust_command_gives_what_the_direct_call_of_the_profile_gives() {
    within(async {
        let script = Script::new();
        let (home, direct) = home_holding(&bob());
        let handle = start(&home, &script).await;

        let trust = within(handle.contact_trust(&direct.account)).await.unwrap();
        let number = within(handle.contact_safety_number(&direct.account))
            .await
            .unwrap();
        let reconfirm = within(handle.reconfirm_contact(&direct.account, TypedSafetyNumber::new("0").unwrap()))
            .await;

        assert_eq!(trust, direct.trust);
        assert_eq!(number.digits(), direct.number.digits());
        assert!(
            matches!(&reconfirm, Err(HandleError::Trust(refused)) if Err(refused.clone()) == direct.reconfirm),
            "{reconfirm:?}"
        );
        assert_eq!(Script::count(&script.directory_connects), 0, "no node asked");
    })
    .await;
}

#[tokio::test]
async fn the_number_typed_back_verifies_the_contact_and_a_wrong_one_writes_nothing() {
    within(async {
        let (home, direct) = home_holding(&bob());
        let script = Script::new();
        let handle = start(&home, &script).await;
        let mut wrong = direct.number.digits().to_owned();
        let last = wrong.pop().unwrap();
        wrong.push(if last == '0' { '1' } else { '0' });

        let refused =
            within(handle.verify_contact(&direct.account, TypedSafetyNumber::new(&wrong).unwrap()))
                .await;
        let after_refusal = within(handle.contact_trust(&direct.account)).await.unwrap();
        within(handle.verify_contact(
            &direct.account,
            TypedSafetyNumber::new(&direct.number.to_string()).unwrap(),
        ))
        .await
        .unwrap();
        let after_verify = within(handle.contact_trust(&direct.account)).await.unwrap();

        assert!(
            matches!(
                &refused,
                Err(HandleError::Trust(TrustError::NumberMismatch))
            ),
            "{refused:?}"
        );
        let printed = format!("{refused:?}");
        assert!(
            !printed.chars().any(|character| character.is_ascii_digit()),
            "{printed}"
        );
        assert!(!after_refusal.verified());
        assert!(after_verify.verified());
    })
    .await;
}

#[tokio::test]
async fn an_account_that_is_no_contact_has_no_number_and_no_trust_to_write() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let stranger = AccountId::from_crypto(bob().account_id());
        let typed = || TypedSafetyNumber::new("0").unwrap();

        let number = within(handle.contact_safety_number(&stranger)).await;
        let verified = within(handle.verify_contact(&stranger, typed())).await;
        let reconfirmed = within(handle.reconfirm_contact(&stranger, typed())).await;
        let trust = within(handle.contact_trust(&stranger)).await;

        for refused in [number.map(drop), verified, reconfirmed] {
            assert!(
                matches!(refused, Err(HandleError::Trust(TrustError::NotAContact))),
                "{refused:?}"
            );
        }
        assert_eq!(trust.unwrap(), ContactTrust::default());
    })
    .await;
}

/// The seed of `provisioning` as a user types it, each group of 4 followed by `letter` when one
/// is given.
fn typed_seed(provisioning: &[u8; 64], letter: Option<u8>) -> TypedSeed {
    let text: String = provisioning
        .chunks(4)
        .flat_map(|group| group.iter().copied().chain(letter))
        .map(char::from)
        .collect();
    TypedSeed::new(&text).unwrap()
}

#[tokio::test]
async fn a_paper_copy_check_compares_the_typed_seed_with_the_account_of_the_profile() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;

        let own =
            within(handle.check_paper_seed(typed_seed(mothers::provisioning_a(), None))).await;
        let other =
            within(handle.check_paper_seed(typed_seed(mothers::provisioning_b(), None))).await;
        let short = within(handle.check_paper_seed(TypedSeed::new("abcd efgh").unwrap())).await;
        // The letter of group 15 of seed A, counted from 1, is `a` and no other is (`v1.checked` of
        // `crates/crypto/tests/vectors/seed_check_letters.txt`).
        let lettered =
            within(handle.check_paper_seed(typed_seed(mothers::provisioning_a(), Some(b'a'))))
                .await;

        assert_eq!(own.unwrap(), PaperSeedCheck::Match);
        assert_eq!(other.unwrap(), PaperSeedCheck::NoMatch);
        assert_eq!(
            short.unwrap(),
            PaperSeedCheck::NotASeed(SeedCause(SeedError::TooShort))
        );
        let every_group_but_15: Vec<usize> = (1..=16).filter(|group| *group != 15).collect();
        assert_eq!(
            lettered.unwrap(),
            PaperSeedCheck::RetypeGroups(every_group_but_15)
        );
        assert_eq!(
            Script::count(&script.directory_connects),
            0,
            "no node asked"
        );
    })
    .await;
}
