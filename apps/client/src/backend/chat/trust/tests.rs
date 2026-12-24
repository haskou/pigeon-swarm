// SPDX-License-Identifier: AGPL-3.0-only
//! Whose number can be compared: a contact, the sender of a message request, and
//! the account of the last add when it was refused for changed keys, which is in
//! no list.

use super::{Compared, compared};
use crate::backend::chat::account::recording::{account, own};
use crate::backend::chat::removal::tests::Idle;
use crate::backend::chat::session::{ChatSession, key_of};

fn session() -> ChatSession<Idle> {
    ChatSession::new(Idle, "/ip4/127.0.0.1/tcp/4003".to_owned(), own(9))
}

#[test]
fn the_account_of_a_refused_add_is_compared_and_is_in_no_list() {
    let mut session = session();
    let [first, second] = [1, 2].map(|person| key_of(&account(person)));
    assert_eq!(compared(&mut session, first), None);
    session.refused_add = Some(account(1));
    assert_eq!(
        compared(&mut session, first),
        Some(Compared::Refused(account(1)))
    );
    assert_eq!(compared(&mut session, second), None);
    assert_eq!(session.accounts.listed().len(), 0);
    assert!(session.requests.is_empty());
    // The answer of one comparison does not end it: a wrong number is typed again.
    assert_eq!(session.refused_add, Some(account(1)));
}

#[test]
fn a_request_of_the_person_is_compared_first_and_the_refused_add_goes() {
    let mut session = session();
    let person = key_of(&account(1));
    session.refused_add = Some(account(1));
    session.requests.insert(person, account(1));
    assert_eq!(
        compared(&mut session, person),
        Some(Compared::Listed(account(1)))
    );
    assert_eq!(session.refused_add, None);
}
