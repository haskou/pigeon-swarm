// SPDX-License-Identifier: AGPL-3.0-only
//! The end wins over the reads: once the handle ends or a deletion of the profile was allowed no
//! read runs, also while a command still runs that nothing cuts. A deletion that was refused, and
//! one whose password was not checked yet, stop no read.
//!
//! The signals are driven alone, with a server that counts, because a close through the handle also
//! ends the command: only the first test here goes that way.

use std::{cell::Cell, future::pending, pin::pin};

use tokio::sync::mpsc;

use super::{
    super::{
        fixture::{Home, PASSWORD, no_deletions, no_unsent, start, until, within},
        net::{OpensAtTheEnd, Script},
    },
    card_of_four_nodes, home_with_bob, in_time,
};
use crate::{
    OwnProfile, Profile,
    handle::{
        GatePassword, HandleError,
        command::{Answer, Reply},
        deletion::{self, DeletionRequest, Deletions},
        interrupts::{Care, Interrupts},
        lifecycle::lifecycle,
        local_read::{LocalRead, LocalReads},
        wire::Slot,
    },
};

#[tokio::test]
async fn a_read_given_after_the_close_is_closed_while_a_whole_command_waits_for_its_node() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_directory();
        let _open = OpensAtTheEnd(&script.directory_gate);
        let _confirm = handle.confirm_senders(&crate::NetworkId::public(), &card_of_four_nodes());
        until(|| Script::count(&script.directory_connects) == 1).await;

        let closing = handle.close();
        let read = in_time(handle.own_profile()).await;

        assert!(matches!(read, Err(HandleError::Closed)), "{read:?}");
        closing.await.unwrap();
    })
    .await;
}

/// The signals of a session over one profile, whose reads are counted and answered as if there were
/// no profile, with one read waiting.
struct Waiting<'test> {
    interrupts: Interrupts<'test>,
    answer: Answer<Option<OwnProfile>>,
    _asks: mpsc::Sender<LocalRead>,
}

fn a_read() -> (LocalRead, Answer<Option<OwnProfile>>) {
    let (reply, answer) = Reply::channel();
    (LocalRead::OwnProfile { reply }, answer)
}

fn one_read_waits<'test>(
    interrupts: Interrupts<'test>,
    served: &'test Cell<usize>,
) -> Waiting<'test> {
    let (asks, waiting) = mpsc::channel(1);
    let (read, answer) = a_read();
    asks.try_send(read).ok().unwrap();
    let reads = LocalReads::new(waiting, |read| {
        served.set(served.get() + 1);
        let LocalRead::OwnProfile { reply } = read else {
            panic!("no other read was given");
        };
        reply.send(Ok(None));
    });
    Waiting {
        interrupts: interrupts.answering(reads),
        answer,
        _asks: asks,
    }
}

fn profile_of(home: &Home) -> Profile {
    (home.opener())().unwrap()
}

fn a_deletion(password: &[u8]) -> (DeletionRequest, Answer<()>) {
    let (reply, answer) = Reply::channel();
    let password = GatePassword::new(std::str::from_utf8(password).unwrap()).unwrap();
    let password = Slot::new(password);
    (
        DeletionRequest::DeleteThisDeviceProfile { password, reply },
        answer,
    )
}

/// What the read that waits is answered while a command of the care `care` runs for ever: `None`
/// for `Closed`.
async fn answered_beside(mut waiting: Waiting<'_>, care: Care) -> Option<Option<OwnProfile>> {
    let (mut reply, _caller) = Reply::<()>::channel();
    let answer = in_time(async {
        tokio::select! {
            ended = waiting.interrupts.drive(care, &mut reply, pending::<()>()) => {
                panic!("the command ended: {ended:?}")
            }
            answer = waiting.answer => answer,
        }
    });
    answer.await.ok().map(|answer| answer.into_inner().unwrap())
}

#[tokio::test]
async fn no_read_runs_after_a_shutdown_or_the_drop_of_the_last_handle_beside_a_whole_command() {
    for requested in [true, false] {
        let home = Home::new();
        let (profile, served) = (profile_of(&home), Cell::new(0));
        let (shared, shutdown, _end) = lifecycle();
        let signals = Interrupts::new(shutdown, no_deletions(&profile), no_unsent(&profile));
        let waiting = one_read_waits(signals, &served);
        let kept = if requested {
            shared.request_shutdown();
            Some(shared)
        } else {
            drop(shared);
            None
        };

        let answer = answered_beside(waiting, Care::Whole).await;

        assert_eq!(served.get(), 0, "no read ran: {requested}");
        assert!(answer.is_none(), "the caller gets `Closed`: {requested}");
        drop(kept);
    }
}

#[tokio::test]
async fn no_read_runs_once_a_deletion_of_the_profile_was_allowed() {
    let home = Home::new();
    let (profile, served) = (profile_of(&home), Cell::new(0));
    let (_shared, shutdown, _end) = lifecycle();
    let signals = Interrupts::new(shutdown, no_deletions(&profile), no_unsent(&profile));
    let mut waiting = one_read_waits(signals, &served);
    let (request, _deleting) = a_deletion(PASSWORD);
    waiting.interrupts.decide(request);
    assert!(waiting.interrupts.deletions.is_allowed());

    waiting.interrupts.serve_a_waiting_read().await;

    assert_eq!(served.get(), 0, "no read ran");
    let answer = in_time(waiting.answer).await;
    assert!(answer.is_err(), "the caller gets `Closed`");
}

/// The wrong password is refused beside a command that may be cut, and the right one waits
/// unchecked behind a whole command: the read runs in both.
#[tokio::test]
async fn a_refused_deletion_and_one_that_waits_behind_a_whole_command_stop_no_read() {
    for (care, password) in [
        (Care::Interruptible, b"a wrong password".as_slice()),
        (Care::Whole, PASSWORD),
    ] {
        let home = Home::new();
        let (profile, served) = (profile_of(&home), Cell::new(0));
        let (_shared, shutdown, _end) = lifecycle();
        let (ask, asked) = deletion::requests();
        let deletions = Deletions::new(asked, &profile);
        let signals = Interrupts::new(shutdown, deletions, no_unsent(&profile));
        let waiting = one_read_waits(signals, &served);
        let (request, deleting) = a_deletion(password);
        ask.try_send(request).ok().unwrap();

        let answer = answered_beside(waiting, care).await;

        assert!(matches!(answer, Some(None)), "{care:?}: the read ran");
        assert_eq!(served.get(), 1, "{care:?}");
        let refused = pin!(deleting).await.ok();
        match care {
            Care::Interruptible => assert!(matches!(
                refused.map(Slot::into_inner),
                Some(Err(HandleError::Gate(_)))
            )),
            Care::Whole => assert!(refused.is_none(), "nobody checked the password"),
        }
    }
}
