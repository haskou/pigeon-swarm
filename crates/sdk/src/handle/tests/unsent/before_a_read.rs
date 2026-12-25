// SPDX-License-Identifier: AGPL-3.0-only
//! A request on an unsent text goes before a read that was given after it, so a caller that lost
//! the answer of a store and reads the unsent texts sees its text. After the end of the handle
//! neither of the two runs with the other.

use std::{
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context, Wake, Waker},
};

use pigeon_platform::clock::SystemClock;
use tokio::sync::mpsc;

use super::{
    super::{
        fixture::{PASSWORD, no_deletions, within},
        net::{Net, Script},
    },
    a_store, bob_id, home_with_bob, stored_in,
};
use crate::{
    Messenger,
    handle::{
        GatePassword, UnsentTextList,
        command::{Answer, Command, Reply},
        deletion::DeletionRequest,
        interrupts::Interrupts,
        lifecycle::lifecycle,
        local_read::{LocalRead, LocalReads},
        session::Session,
        shared::SharedConnector,
        unsent::{UnsentServer, requests},
        wire::Slot,
    },
    profile::username::UsernameConfig,
};

/// Runs once, the moment the owner thread gives the answer that this waits for, before the session
/// looks for the next call.
struct AtTheAnswer(Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl Wake for AtTheAnswer {
    fn wake(self: Arc<Self>) {
        if let Some(ask) = self.0.lock().unwrap().take() {
            ask();
        }
    }
}

/// A read of the unsent texts of Bob, and the end its caller waits on.
fn a_read() -> (LocalRead, Answer<UnsentTextList>) {
    let (reply, answer) = Reply::channel();
    let account = Slot::new(bob_id());
    (LocalRead::UnsentTexts { account, reply }, answer)
}

#[tokio::test]
async fn a_read_after_a_store_whose_answer_was_lost_shows_the_text_when_both_wait_for_one_command()
{
    within(async {
        let home = home_with_bob();
        let profile = home.open_here().unwrap();
        let (_shared, shutdown, _end) = lifecycle();
        let (ask, asked) = requests();
        let unsent = UnsentServer::new(asked, &profile);
        let signals = Interrupts::new(shutdown.clone(), no_deletions(&profile), unsent);
        let connector = SharedConnector::new(Net(Script::new()), shutdown);
        let messenger = Messenger::new(connector.clone(), &profile, Arc::new(SystemClock)).unwrap();
        let usernames = UsernameConfig::standard().unwrap();
        let (writes, commands) = mpsc::channel(1);
        let (asks, reads) = mpsc::channel(1);
        let (_returns, returned) = mpsc::unbounded_channel();
        let session = Session::new(&messenger, &profile, connector, signals, &usernames, reads);
        let (reply, answered) = Reply::<()>::channel();
        let refuse = Slot::new(true);
        writes
            .try_send(Command::SetRefuseStrangers { refuse, reply })
            .ok()
            .unwrap();
        drop(writes);
        let (read, shown) = a_read();
        let waker = Waker::from(Arc::new(AtTheAnswer(Mutex::new(Some(Box::new(
            move || {
                let (store, lost) = a_store("asked before the read");
                drop(lost);
                ask.try_send(store).ok().unwrap();
                asks.try_send(read).ok().unwrap();
            },
        ))))));
        let mut answered = pin!(answered);
        let waits = answered.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(waits.is_pending());

        assert!(Box::pin(session.run(commands, returned)).await.is_none());

        answered.await.unwrap().into_inner().unwrap();
        let shown = shown.await.unwrap().into_inner().unwrap();
        let [text] = shown.texts() else {
            panic!("{} texts are shown", shown.texts().len());
        };
        assert_eq!(text.text(), b"asked before the read");
    })
    .await;
}

#[tokio::test]
async fn a_store_that_waits_beside_a_read_is_not_served_with_it_once_the_handle_ends() {
    for deleted in [false, true] {
        let home = home_with_bob();
        let profile = home.open_here().unwrap();
        let (shared, shutdown, _end) = lifecycle();
        let (ask, asked) = requests();
        let unsent = UnsentServer::new(asked, &profile);
        let (asks, waiting) = mpsc::channel(1);
        let reads = LocalReads::new(waiting, |_| panic!("no read runs"));
        let signals = Interrupts::new(shutdown, no_deletions(&profile), unsent);
        let mut interrupts = signals.answering(reads);
        ask.try_send(a_store("too late").0).ok().unwrap();
        let (read, mut shown) = a_read();
        asks.try_send(read).ok().unwrap();
        let (deletion_reply, _waits) = Reply::<()>::channel();
        let password = std::str::from_utf8(PASSWORD).unwrap();
        if deleted {
            interrupts.decide(DeletionRequest::DeleteThisDeviceProfile {
                password: Slot::new(GatePassword::new(password).unwrap()),
                reply: deletion_reply,
            });
            assert!(interrupts.deletions.is_allowed());
        } else {
            shared.request_shutdown();
        }

        interrupts.serve_a_waiting_read().await;

        assert_eq!(stored_in(&profile), [], "deleted: {deleted}");
        assert!(shown.try_recv().is_err(), "deleted: {deleted}");
    }
}
