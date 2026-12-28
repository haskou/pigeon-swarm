// SPDX-License-Identifier: AGPL-3.0-only
//! A request on an unsent text at the end of the handle: one whose call was made before the end is
//! served, whether its caller waits or not, a later one is `Closed` and stores nothing, and after
//! an allowed deletion of the profile nothing is served.

use std::{future::pending, sync::Arc};

use pigeon_platform::clock::SystemClock;
use tokio::sync::mpsc;

use super::{
    super::{
        fixture::{PASSWORD, card_of, network, no_deletions, roles, start, until, within},
        net::{Net, OpensAtTheEnd, Script},
    },
    a_store, bob_id, home_with_bob, stored_in, text,
};
use crate::{
    Messenger, Profile,
    handle::{
        GatePassword, HandleError, UnsentText,
        command::{Answer, Reply},
        deletion::{DeletionRequest, Deletions},
        interrupts::{Care, Interrupts},
        lifecycle::lifecycle,
        session::Session,
        shared::SharedConnector,
        unsent::{UnsentRequest, UnsentServer, requests},
        wire::Slot,
    },
    profile::username::UsernameConfig,
};

/// A store of `words` for Bob, already in `ask`, and the end its caller waits on.
fn asked_to_store(ask: &mpsc::Sender<UnsentRequest>, words: &str) -> Answer<UnsentText> {
    let (request, answer) = a_store(words);
    ask.try_send(request).ok().unwrap();
    answer
}

/// Runs the session of `interrupts` over `profile` to its end, with no command: whether it ended
/// for a deletion of the profile.
async fn run_a_session(profile: &Profile, interrupts: Interrupts<'_>) -> bool {
    let closing = interrupts.shutdown.clone();
    let connector = SharedConnector::new(Net(Script::new()), closing);
    let messenger = Messenger::new(connector.clone(), profile, Arc::new(SystemClock)).unwrap();
    let usernames = UsernameConfig::standard().unwrap();
    let (_commands, queue) = mpsc::channel(1);
    let (_reads, reads) = mpsc::channel(1);
    let session = Session::new(
        &messenger, profile, connector, interrupts, &usernames, reads,
    );
    let (_returns, returned) = mpsc::unbounded_channel();
    Box::pin(session.run(queue, returned)).await.is_some()
}

#[tokio::test]
async fn a_request_in_the_channel_at_the_shutdown_is_served_whether_its_caller_waits_or_not() {
    for caller_waits in [true, false] {
        let home = home_with_bob();
        let profile = home.open_here().unwrap();
        let (shared, shutdown, _end) = lifecycle();
        let (ask, asked) = requests();
        let unsent = UnsentServer::new(asked, &profile);
        let interrupts = Interrupts::new(shutdown, no_deletions(&profile), unsent);
        let answer = asked_to_store(&ask, "before the end");
        let answer = caller_waits.then_some(answer);
        shared.request_shutdown();

        assert!(!Box::pin(run_a_session(&profile, interrupts)).await);

        let stored = stored_in(&profile);
        assert_eq!(stored.len(), 1, "caller waits: {caller_waits}");
        if let Some(answer) = answer {
            let row = answer.await.unwrap().into_inner().unwrap().history_row();
            assert_eq!(stored, [(row, "before the end".to_owned())]);
        }
    }
}

#[tokio::test]
async fn a_store_is_answered_after_the_shutdown_was_asked_while_a_whole_command_still_runs() {
    within(async {
        let home = home_with_bob();
        let profile = home.open_here().unwrap();
        let (shared, shutdown, _end) = lifecycle();
        let (ask, asked) = requests();
        let unsent = UnsentServer::new(asked, &profile);
        let mut interrupts = Interrupts::new(shutdown, no_deletions(&profile), unsent);
        let (mut reply, _caller) = Reply::<()>::channel();
        shared.request_shutdown();
        let answer = asked_to_store(&ask, "during the end");

        let stored = tokio::select! {
            ended = interrupts.drive(Care::Whole, &mut reply, pending::<()>()) => {
                panic!("the command ended: {ended:?}")
            }
            stored = answer => stored.unwrap().into_inner(),
        };

        let row = stored.unwrap().history_row();
        assert_eq!(stored_in(&profile), [(row, "during the end".to_owned())]);
    })
    .await;
}

#[tokio::test]
async fn a_waiting_request_after_an_allowed_deletion_is_closed_and_stores_nothing() {
    let home = home_with_bob();
    let profile = home.open_here().unwrap();
    let (_shared, shutdown, _end) = lifecycle();
    let (ask, asked) = requests();
    let (_, no_requests) = crate::handle::deletion::requests();
    let unsent = UnsentServer::new(asked, &profile);
    let mut interrupts = Interrupts::new(shutdown, Deletions::new(no_requests, &profile), unsent);
    let (deletion_reply, _waiting) = Reply::<()>::channel();
    let password = GatePassword::new(std::str::from_utf8(PASSWORD).unwrap()).unwrap();
    interrupts.decide(DeletionRequest::DeleteThisDeviceProfile {
        password: Slot::new(password),
        reply: deletion_reply,
    });
    let answer = asked_to_store(&ask, "too late");

    assert!(
        Box::pin(run_a_session(&profile, interrupts)).await,
        "it was allowed"
    );

    assert!(
        answer.await.is_err(),
        "the reply dropped, which is `Closed`"
    );
    assert_eq!(stored_in(&profile), []);
}

#[tokio::test]
async fn a_text_whose_caller_left_before_it_was_stored_is_stored() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        let before = Script::count(&script.directory_connects);
        script.hold_directory();
        let _open = OpensAtTheEnd(&script.directory_gate);
        let card = card_of(bob_id().as_crypto());
        let _send = handle.send(receiver, &card, &public, text("sent"));
        until(|| Script::count(&script.directory_connects) == before + 1).await;

        drop(handle.store_unsent(&bob_id(), &public, text("kept"), None));
        handle.close().await.unwrap();

        assert_eq!(
            Script::count(&script.directory_connects),
            before + 1,
            "no dial after the request"
        );
        let profile = home.reopened().await;
        let texts: Vec<_> = stored_in(&profile)
            .into_iter()
            .map(|(_, text)| text)
            .collect();
        assert_eq!(texts, ["kept"]);
    })
    .await;
}

#[tokio::test]
async fn the_future_that_outlives_the_last_handle_gives_the_row() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        let store = handle.store_unsent(&bob_id(), &network(b"public"), text("kept"), None);
        drop(handle);

        let row = store.await.unwrap().history_row();

        let profile = home.reopened().await;
        assert_eq!(stored_in(&profile), [(row, "kept".to_owned())]);
    })
    .await;
}

#[tokio::test]
async fn a_store_after_the_close_was_asked_is_stored_or_closed_and_never_lost() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        let closing = handle.close();
        let store = handle.store_unsent(&bob_id(), &network(b"public"), text("late"), None);
        closing.await.unwrap();
        let answer = store.await;
        let after = handle
            .store_unsent(&bob_id(), &network(b"public"), text("after"), None)
            .await;

        assert!(matches!(after, Err(HandleError::Closed)), "{after:?}");
        let profile = home.reopened().await;
        match answer {
            Ok(stored) => assert_eq!(
                stored_in(&profile),
                [(stored.history_row(), "late".to_owned())]
            ),
            Err(HandleError::Closed) => assert_eq!(stored_in(&profile), []),
            Err(other) => panic!("{other:?}"),
        }
    })
    .await;
}
