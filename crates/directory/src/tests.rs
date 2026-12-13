// SPDX-License-Identifier: AGPL-3.0-only
//! The R3 fetch against a scripted source: the list is asked for once, for the
//! account it names, and its bytes arrive unchanged.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use pigeon_crypto::account::AccountId;
use pigeon_crypto::mothers::{self, Account};

use super::{DeviceListSource, fetch_for_r3};

/// A source that answers every request with `answer` and records the accounts
/// it was asked for.
struct Scripted {
    answer: Result<Vec<u8>, &'static str>,
    asked: Vec<AccountId>,
}

impl DeviceListSource for Scripted {
    type Error = &'static str;

    fn fetch_device_list(
        &mut self,
        account_id: &AccountId,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> {
        self.asked.push(*account_id);
        std::future::ready(self.answer.clone())
    }
}

/// Runs `future`, which never waits, to its end.
fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("the scripted source never waits"),
    }
}

/// The account of a fixed test seed.
fn account() -> AccountId {
    *Account::of(mothers::provisioning_a()).keys().account_id()
}

#[test]
fn the_fetch_asks_once_for_the_account_and_returns_the_served_bytes_for_it() {
    let mut source = Scripted {
        answer: Ok(vec![1, 2, 3]),
        asked: Vec::new(),
    };
    let fetched = ready(fetch_for_r3(&mut source, &account())).expect("served");
    assert_eq!(source.asked, [account()]);
    assert_eq!(fetched.bytes(), [1, 2, 3]);
    assert_eq!(fetched.account_id(), &account());
}

#[test]
fn a_failed_request_returns_the_error_of_the_source_and_no_list() {
    let mut source = Scripted {
        answer: Err("offline"),
        asked: Vec::new(),
    };
    let failed = ready(fetch_for_r3(&mut source, &account()));
    assert_eq!(failed.err(), Some("offline"));
    assert_eq!(source.asked.len(), 1);
}
