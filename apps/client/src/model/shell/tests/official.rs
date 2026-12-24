// SPDX-License-Identifier: AGPL-3.0-only
//! Which names "Not official" stands at, for each trust.

use crate::model::shell::official::{FOUND_TRUST, is_marked, is_sender_marked};
use crate::port::chat::{ContactName, RequestTrust, Trust};
use crate::port::doubles::chat::account_number;

/// The name "Support" of another account.
fn support(imitates: bool) -> ContactName {
    ContactName::of_another("Support".to_owned(), imitates)
}

#[test]
fn only_a_verified_account_is_free_of_the_mark() {
    for (trust, marked) in [
        (Some(Trust::Verified), false),
        (Some(Trust::NotVerified), true),
        (Some(Trust::KeysChangedVerified), true),
        (Some(Trust::KeysChangedNotVerified), true),
        (Some(FOUND_TRUST), true),
        (None, true),
    ] {
        assert_eq!(is_marked(trust, &support(true)), marked, "{trust:?}");
        assert!(!is_marked(trust, &support(false)), "{trust:?}");
    }
    for (trust, marked) in [
        (RequestTrust::Compared, false),
        (RequestTrust::NotCompared, true),
        (RequestTrust::KeysChanged, true),
    ] {
        assert_eq!(is_sender_marked(trust, &support(true)), marked, "{trust:?}");
        assert!(!is_sender_marked(trust, &support(false)), "{trust:?}");
    }
}

#[test]
fn a_name_of_the_user_and_an_account_number_have_no_mark() {
    for name in [
        ContactName::chosen("Support".to_owned()),
        ContactName::unnamed(&account_number(1)),
    ] {
        assert!(!is_marked(Some(Trust::NotVerified), &name), "{name:?}");
    }
}
