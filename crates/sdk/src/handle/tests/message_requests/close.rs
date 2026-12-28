// SPDX-License-Identifier: AGPL-3.0-only
//! A close while the delete of many message requests runs (ADR 0028 section 2.9, "Caller cancels"):
//! the delete asks for it before each stored head and is taken back whole.

use std::{
    sync::{Arc, Condvar, Mutex},
    time::SystemTime,
};

use pigeon_crypto::{clock::Clock, mothers};
use pigeon_platform::clock::SystemClock;

use super::super::{
    contact_list::{home_with, of, running},
    fixture::{runtime, until, within},
    net::{Net, Script},
};
use super::{FIRST_SEEN, accounts, listed_names, requested, size};
use crate::{
    MessageRequestText,
    handle::{Handle, HandleError, HandleLimits},
    identifiers::AccountId,
};

/// What a [`HoldingClock`] does with a read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reads {
    /// Every read passes.
    Pass,
    /// The next read is held.
    HoldNext,
    /// A read is held.
    Held,
}

/// A wall clock that holds the thread of one read until it is let go.
struct HoldingClock {
    reads: Mutex<Reads>,
    changed: Condvar,
}

impl HoldingClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            reads: Mutex::new(Reads::Pass),
            changed: Condvar::new(),
        })
    }

    fn set(&self, reads: Reads) {
        *self.reads.lock().unwrap() = reads;
        self.changed.notify_all();
    }

    fn holds(&self) -> bool {
        *self.reads.lock().unwrap() == Reads::Held
    }
}

impl Clock for HoldingClock {
    fn now(&self) -> SystemTime {
        let mut reads = self.reads.lock().unwrap();
        if *reads == Reads::HoldNext {
            *reads = Reads::Held;
            let _passes = self
                .changed
                .wait_while(reads, |reads| *reads == Reads::Held)
                .unwrap();
        }
        SystemClock.now()
    }
}

/// Lets the held read go when it drops, so a failed assertion ends the test with its message.
struct LetsGoAtTheEnd(Arc<HoldingClock>);

impl Drop for LetsGoAtTheEnd {
    fn drop(&mut self) {
        self.0.set(Reads::Pass);
    }
}

/// The texts of the request of each of `accounts`.
async fn texts_of(handle: &Handle, accounts: &[AccountId]) -> Vec<Vec<Vec<u8>>> {
    let mut texts = Vec::new();
    for account in accounts {
        let kept = handle.message_request_texts(account).await.unwrap();
        texts.push(
            kept.texts()
                .iter()
                .map(|kept| MessageRequestText::text(kept).to_vec())
                .collect(),
        );
    }
    texts
}

#[tokio::test]
async fn a_close_takes_a_running_delete_of_many_back_whole_and_the_next_open_can_delete_them() {
    within(async {
        let mut requests = Vec::new();
        let home = home_with(|profile| {
            for (seed, text) in [
                (mothers::provisioning_b(), "one"),
                (mothers::provisioning_c(), "two"),
                (mothers::provisioning_d(), "three"),
            ] {
                let peer = requested(profile, seed, FIRST_SEEN);
                let time_and_text = (1_000, text.as_bytes());
                assert!(profile.keep_request_text_for_a_test(
                    &peer.account_id(),
                    time_and_text,
                    true
                ));
                requests.push(of(&peer));
            }
        });
        let clock = HoldingClock::new();
        let _end = LetsGoAtTheEnd(Arc::clone(&clock));
        let (open, wall_clock) = (home.opener(), Arc::clone(&clock));
        let handle = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Script::new()),
            move || open().map(|profile| profile.on_wall_clock_for_a_test(wall_clock)),
        )
        .await
        .unwrap();
        let named = listed_names(&handle).await;
        // The delete reads the time once, before its transaction.
        clock.set(Reads::HoldNext);

        let delete = handle.delete_message_requests(&named);
        until(|| clock.holds()).await;
        let close = handle.close();
        clock.set(Reads::Pass);

        assert!(matches!(delete.await, Err(HandleError::Closed)));
        close.await.unwrap();
        let (reopened, _script) = running(&home).await;
        let page = reopened.message_requests(None, size(10)).await.unwrap();
        assert_eq!(accounts(&page).len(), 3, "no request was deleted");
        assert_eq!(
            texts_of(&reopened, &requests).await,
            [[b"one".to_vec()], [b"two".to_vec()], [b"three".to_vec()]]
        );
        let deleted = reopened.delete_message_requests(&named).await.unwrap();
        assert_eq!((deleted.deleted(), deleted.unreadable()), (3, 0));
    })
    .await;
}
