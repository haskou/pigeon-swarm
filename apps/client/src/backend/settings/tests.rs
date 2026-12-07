// SPDX-License-Identifier: AGPL-3.0-only
//! The settings, checked with the account library.

use std::time::Duration;

use pigeon_sdk::UnlockBudget;

use super::{budget_from, parse};
use crate::model::settings::{ConfigError, Settings, UNLOCK_BUDGET_MS};

/// A node address of the form the library accepts.
const NODE: &str =
    "/ip4/127.0.0.1/tcp/4003/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

#[test]
fn an_address_the_library_accepts_is_kept() {
    let text = format!("node_addresses = [\"{NODE}\"]");
    let settings = parse(text.as_bytes()).expect("the address has the form of a node address");
    assert_eq!(settings.node_addresses(), [NODE.to_owned()]);
}

#[test]
fn an_address_the_library_refuses_is_a_bad_address() {
    for address in [
        "/ip4/127.0.0.1/tcp/4003",
        "not an address",
        "/dns4/example.org/tcp/4003/p2p/not-a-peer",
    ] {
        let text = format!("node_addresses = [\"{address}\"]");
        assert_eq!(
            parse(text.as_bytes()),
            Err(ConfigError::BadAddress),
            "{address}"
        );
    }
}

#[test]
fn no_file_gives_the_default_budget_of_the_library() {
    let budget = budget_from(&Settings::default()).expect("the default is in range");
    assert_eq!(budget.get(), UnlockBudget::DEFAULT.get());
}

#[test]
fn the_budget_of_the_file_is_the_budget_of_the_library() {
    for millis in [UNLOCK_BUDGET_MS.min, 1500, UNLOCK_BUDGET_MS.max] {
        let text = format!("unlock_budget_ms = {millis}");
        let settings = parse(text.as_bytes()).expect("the budget is in range");
        let budget = budget_from(&settings).expect("the library takes the budget");
        assert_eq!(budget.get(), Duration::from_millis(u64::from(millis)));
    }
}

#[test]
fn the_range_of_the_budget_is_that_of_the_library() {
    assert_eq!(
        UnlockBudget::MIN,
        Duration::from_millis(u64::from(UNLOCK_BUDGET_MS.min))
    );
    assert_eq!(
        UnlockBudget::MAX,
        Duration::from_millis(u64::from(UNLOCK_BUDGET_MS.max))
    );
}
