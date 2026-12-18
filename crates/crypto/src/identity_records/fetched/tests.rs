// SPDX-License-Identifier: AGPL-3.0-only
//! The private checks of the set of answers; the decision over it is tested in
//! `tests/it/r3_decision.rs`.

use super::*;
use crate::account::ACCOUNT_ID_LEN;

fn account(byte: u8) -> AccountId {
    AccountId::from_stored_bytes([byte; ACCOUNT_ID_LEN])
}

fn list(account_id: &AccountId) -> FetchedDeviceList {
    FetchedDeviceList {
        account_id: *account_id,
        bytes: vec![1, 2, 3],
    }
}

#[test]
fn a_set_with_an_answer_is_not_empty_and_counts_it() {
    let id = account(7);

    let one =
        FetchedAnswers::collect(&id, vec![list(&id)], AskedNodes::Every).expect("one account");
    let none = FetchedAnswers::collect(&id, Vec::new(), AskedNodes::Every).expect("one account");

    assert!(!one.is_empty());
    assert_eq!(one.len(), 1);
    assert!(none.is_empty());
    assert_eq!(none.len(), 0);
}

#[test]
fn a_list_of_another_account_refuses_the_whole_set() {
    let (id, other) = (account(7), account(8));

    let mixed = FetchedAnswers::collect(&id, vec![list(&id), list(&other)], AskedNodes::Every);

    assert_eq!(mixed.err(), Some(RecordError::WrongAccount));
}
