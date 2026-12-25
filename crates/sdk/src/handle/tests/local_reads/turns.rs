// SPDX-License-Identifier: AGPL-3.0-only
//! Neither side starves the other: an operation goes on beside a queue that is full of reads, and
//! commands that follow one another let a read through between two of them.

use std::sync::Arc;

use pigeon_platform::clock::SystemClock;
use tokio::sync::mpsc;

use super::{
    super::{
        fixture::{Home, no_deletions, no_unsent},
        net::{Net, Script},
    },
    bob_id, home_with_bob, in_time,
};
use crate::{
    Messenger, OwnProfile,
    handle::{
        LocalContactName, MAX_QUEUE_DEPTH,
        command::{Command, Reply},
        interrupts::{Care, Interrupts},
        lifecycle::lifecycle,
        local_read::{LocalRead, LocalReads},
        session::Session,
        shared::SharedConnector,
        wire::Slot,
    },
    profile::username::UsernameConfig,
};

#[tokio::test]
async fn an_operation_that_waits_for_a_task_ends_after_at_most_three_reads_of_a_full_queue() {
    const MOST_SERVED: usize = 3;
    let home = Home::new();
    let profile = (home.opener())().unwrap();
    let (_shared, shutdown, _end) = lifecycle();
    let (asks, waiting) = mpsc::channel(MAX_QUEUE_DEPTH);
    let mut answers = Vec::new();
    for _ in 0..MAX_QUEUE_DEPTH {
        let (reply, answer) = Reply::<Option<OwnProfile>>::channel();
        let read = LocalRead::OwnProfile { reply };
        asks.try_send(read).ok().unwrap();
        answers.push(answer);
    }
    let mut served = 0;
    let reads = LocalReads::new(waiting, |_| served += 1);
    let signals = Interrupts::new(shutdown, no_deletions(&profile), no_unsent(&profile));
    let mut interrupts = signals.answering(reads);
    let task = tokio::spawn(async {});
    let (mut reply, _caller) = Reply::<()>::channel();

    let ended = in_time(interrupts.drive(Care::Whole, &mut reply, task)).await;

    assert!(ended.is_some());
    drop(interrupts);
    assert!((1..=MOST_SERVED).contains(&served), "{served} were served");
}

/// Both queues are filled before the session runs, so the order is the one of the session alone.
/// Each read shows the write before it and not the next one.
#[tokio::test]
async fn one_waiting_read_runs_after_each_of_the_commands_that_follow_one_another() {
    let home = home_with_bob();
    let profile = home.open_here().unwrap();
    let (_shared, shutdown, _end) = lifecycle();
    let (writes, commands) = mpsc::channel(3);
    let (asks, reads) = mpsc::channel(2);
    let (_returns, returned) = mpsc::unbounded_channel();
    let mut written = Vec::new();
    for name in ["one", "two", "three"] {
        let (reply, answer) = Reply::<()>::channel();
        let command = Command::SetContactLocalName {
            account: Slot::new(bob_id()),
            name: Slot::new(Some(LocalContactName::new(name).unwrap())),
            reply,
        };
        writes.try_send(command).ok().unwrap();
        written.push(answer);
    }
    let mut shown = Vec::new();
    for _ in 0..2 {
        let (reply, answer) = Reply::channel();
        let account = Slot::new(bob_id());
        let read = LocalRead::ContactLocalName { account, reply };
        asks.try_send(read).ok().unwrap();
        shown.push(answer);
    }
    drop((writes, asks));
    let connector = SharedConnector::new(Net(Script::new()), shutdown.clone());
    let messenger = Messenger::new(connector.clone(), &profile, Arc::new(SystemClock)).unwrap();
    let signals = Interrupts::new(shutdown, no_deletions(&profile), no_unsent(&profile));
    let usernames = UsernameConfig::standard().unwrap();
    let session = Session::new(&messenger, &profile, connector, signals, &usernames, reads);

    assert!(
        in_time(Box::pin(session.run(commands, returned)))
            .await
            .is_none()
    );

    for answer in written {
        answer.await.unwrap().into_inner().unwrap();
    }
    let mut names = Vec::new();
    for answer in shown {
        let name = answer.await.unwrap().into_inner().unwrap().unwrap();
        names.push(name.as_str().to_owned());
    }
    assert_eq!(names, ["one", "two"]);
}
