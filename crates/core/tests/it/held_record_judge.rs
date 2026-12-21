// SPDX-License-Identifier: AGPL-3.0-only
//! `held_record::judge` over real signed lists: answers that cannot be made
//! into one decision (a list of another account, or none that verifies) are no
//! news and never an error, while the same call with a good list decides.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_core::held_record::{HeldDeviceList, Verdict, judge};
use pigeon_crypto::{
    device::DeviceId,
    identity_records::{
        device_list::{DeviceSet, VerifiedDeviceList},
        fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList},
    },
    mothers::{self, Account},
};

fn answers_of(account: &Account, lists: Vec<Vec<u8>>) -> FetchedAnswers {
    let account_id = account.keys().account_id();
    let fetched = lists
        .into_iter()
        .map(|bytes| FetchedDeviceList::for_tests(account_id, bytes))
        .collect();
    FetchedAnswers::for_tests(account_id, fetched, AskedNodes::Every).unwrap()
}

fn first_device() -> DeviceSet {
    let mut set = DeviceSet::new();
    set.add(DeviceId::new(1).unwrap(), mothers::device_auth_public_key())
        .unwrap();
    set
}

#[test]
fn answers_that_cannot_be_decided_are_no_news_and_a_list_that_links_is_judged() {
    let alice = Account::of(mothers::provisioning_a());
    let first = first_device();
    let held_bytes = alice.device_list(1, &first);
    let held = VerifiedDeviceList::verify(&held_bytes, alice.keys(), None).unwrap();
    let held = HeldDeviceList::new(&held, &held_bytes);
    let new_key = mothers::device_auth_public_key();
    let mut grown = first;
    grown.add(DeviceId::new(2).unwrap(), new_key).unwrap();

    // No answer verifies under the account: the decision is an error, which
    // `judge` turns into no news.
    let stranger = Account::of(mothers::provisioning_b());
    let foreign = stranger.device_list(2, &grown);
    let answers = answers_of(&alice, vec![foreign]);
    assert!(matches!(
        judge(&answers, alice.keys(), held, 1, &new_key),
        Verdict::NoNews
    ));

    // The twin: the account's own list at the same version links the key.
    let own = alice.device_list(2, &grown);
    let answers = answers_of(&alice, vec![own]);
    assert!(matches!(
        judge(&answers, alice.keys(), held, 1, &new_key),
        Verdict::Linked { .. }
    ));
}
