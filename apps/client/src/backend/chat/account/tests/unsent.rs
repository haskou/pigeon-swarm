// SPDX-License-Identifier: AGPL-3.0-only
//! A message that was not sent, over days of the runtime: no tick, no read of
//! the inbox and no retry sends it.

use std::cell::Cell;
use std::rc::Rc;

use tokio::sync::oneshot;

use super::super::recording::account;
use super::{Call, Duration, INBOX, PERIOD, Recording, Rig, key_of, read, rotation, run};
use crate::backend::chat::talk::{Typed, send};
use crate::port::chat::{MessageText, SendFault};

/// Seven days: longer than any wait of the runtime.
const DAYS: Duration = Duration::from_hours(7 * 24);

#[test]
fn an_unsent_message_is_never_sent_without_a_press() {
    run(async {
        let double = Recording::default();
        double.stay_quiet();
        let rig = Rig::new(double);
        let one = account(1);
        if let Some(session) = rig.shared.borrow_mut().session.as_mut() {
            session.rid = Some(INBOX);
            session.accounts.hold(key_of(&one), one);
        }
        let sends = Rc::new(Cell::new(0));
        let press = || {
            let (reply, stored) = oneshot::channel();
            let typed = Typed {
                key: key_of(&one),
                text: MessageText::new("hola".to_owned()),
                replaces: None,
            };
            let sends = Rc::clone(&sends);
            send(&rig.shared, typed, reply, |_, _| async move {
                sends.set(sends.get() + 1);
                Err(SendFault::Unreachable)
            });
            stored
        };
        let stored = press().await.expect("an answer").expect("it is stored");
        assert!(stored.sent.await.is_ok_and(|sent| sent.is_err()));
        assert!(rig.spawn(PERIOD * 600));
        tokio::time::sleep(DAYS).await;
        assert!(rig.count(&rotation()) > 1_000, "the ticks ran");
        assert!(rig.count(&read()) > 100_000, "the inbox was read");
        assert_eq!(sends.get(), 1);
        assert_eq!(rig.double.resent(), []);
        assert_eq!(rig.count(&Call::StoreUnsent(key_of(&one), None)), 1);
        // The next press is a send.
        let stored = press().await.expect("an answer").expect("it is stored");
        assert!(stored.sent.await.is_ok());
        assert_eq!(sends.get(), 2);
    });
}
