// SPDX-License-Identifier: AGPL-3.0-only
//! Each rule of the settings file, one key at a time.

use super::{
    ConfigError, HISTORY_PAGE_SIZE, Key, MAX_LEN, MAX_NODE_ADDRESSES, RECHECK_MAX_MINUTES,
    RECHECK_MIN_MINUTES, Range, Settings, UNLOCK_BUDGET_MS,
};

/// A node address of the form the tests accept.
const NODE: &str =
    "/ip4/127.0.0.1/tcp/4003/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The check of the form of an address in these tests: a text that names a
/// peer. The real check is that of the account library, in the backend.
fn names_a_peer(text: &str) -> bool {
    text.contains("/p2p/")
}

fn parse(text: &str) -> Result<Settings, ConfigError> {
    Settings::parse(text.as_bytes(), names_a_peer)
}

/// The number keys and their ranges.
const NUMBERS: [(Key, Range); 4] = [
    (Key::HistoryPageSize, HISTORY_PAGE_SIZE),
    (Key::RecheckMinMinutes, RECHECK_MIN_MINUTES),
    (Key::RecheckMaxMinutes, RECHECK_MAX_MINUTES),
    (Key::UnlockBudgetMs, UNLOCK_BUDGET_MS),
];

/// The value `settings` has for the number key `key`.
fn value_of(settings: &Settings, key: Key) -> Option<u32> {
    match key {
        Key::HistoryPageSize => Some(settings.history_page_size()),
        Key::RecheckMinMinutes => Some(settings.recheck_minutes().0),
        Key::RecheckMaxMinutes => Some(settings.recheck_minutes().1),
        Key::UnlockBudgetMs => Some(settings.unlock_budget_ms()),
        Key::NodeAddresses => None,
    }
}

#[test]
fn an_empty_file_gives_every_default_and_no_node() {
    let settings = parse("").expect("an empty file is valid");
    assert_eq!(settings, Settings::default());
    assert_eq!(settings.node_addresses(), Vec::<String>::new());
    assert_eq!(settings.history_page_size(), 50);
    assert_eq!(settings.recheck_minutes(), (15, 45));
    assert_eq!(settings.unlock_budget_ms(), 1000);
}

#[test]
fn the_keys_are_the_closed_list_of_the_decision() {
    let names: Vec<&str> = Key::ALL.iter().map(|key| key.name()).collect();
    assert_eq!(
        names,
        [
            "node_addresses",
            "history_page_size",
            "recheck_min_minutes",
            "recheck_max_minutes",
            "unlock_budget_ms"
        ]
    );
}

#[test]
fn a_key_outside_the_list_is_refused_and_its_name_is_not_kept() {
    for name in ["password", "seed", "tier", "pinned", "kdf_memory", "nodes"] {
        assert_eq!(
            parse(&format!("{name} = 1")),
            Err(ConfigError::UnknownKey),
            "{name}"
        );
    }
}

#[test]
fn a_nested_table_is_an_unknown_key() {
    assert_eq!(
        parse("[client]\nhistory_page_size = 10"),
        Err(ConfigError::UnknownKey)
    );
}

#[test]
fn text_that_is_no_toml_is_malformed() {
    for text in [
        "history_page_size",
        "= 3",
        "history_page_size = ",
        "[unclosed",
    ] {
        assert_eq!(parse(text), Err(ConfigError::Malformed), "{text}");
    }
}

#[test]
fn a_key_named_twice_is_malformed() {
    assert_eq!(
        parse("history_page_size = 10\nhistory_page_size = 20"),
        Err(ConfigError::Malformed)
    );
}

#[test]
fn a_file_over_the_cap_is_too_large_and_one_at_the_cap_is_read() {
    let at_cap = format!("{}\n", "#".repeat(MAX_LEN - 1));
    assert_eq!(at_cap.len(), MAX_LEN);
    assert_eq!(parse(&at_cap), Ok(Settings::default()));
    let over = "#".repeat(MAX_LEN + 1);
    assert_eq!(parse(&over), Err(ConfigError::TooLarge));
}

#[test]
fn bytes_that_are_not_utf8_are_refused() {
    assert_eq!(
        Settings::parse(b"history_page_size = 1\xff", names_a_peer),
        Err(ConfigError::NotUtf8)
    );
}

#[test]
fn each_number_takes_both_ends_of_its_range() {
    for (key, range) in NUMBERS {
        for value in [range.min, range.max] {
            // The two waits of the re-check must stay in order.
            let text = match key {
                Key::RecheckMinMinutes => {
                    format!("{} = {value}\nrecheck_max_minutes = 45", key.name())
                }
                Key::RecheckMaxMinutes => {
                    format!("{} = {value}\nrecheck_min_minutes = 5", key.name())
                }
                Key::NodeAddresses | Key::HistoryPageSize | Key::UnlockBudgetMs => {
                    format!("{} = {value}", key.name())
                }
            };
            let settings = parse(&text).unwrap_or_else(|error| panic!("{text}: {error:?}"));
            assert_eq!(value_of(&settings, key), Some(value), "{text}");
        }
    }
}

#[test]
fn each_number_outside_its_range_is_refused_with_both_ends_never_clamped() {
    for (key, range) in NUMBERS {
        let refused = ConfigError::OutOfRange {
            key,
            min: range.min,
            max: range.max,
        };
        for value in [
            i64::from(range.min) - 1,
            i64::from(range.max) + 1,
            -1,
            i64::MAX,
        ] {
            let text = format!("{} = {value}", key.name());
            assert_eq!(parse(&text), Err(refused), "{text}");
        }
    }
}

#[test]
fn each_number_of_the_wrong_kind_is_refused() {
    for (key, _range) in NUMBERS {
        for value in ["\"10\"", "10.0", "true", "[10]"] {
            let text = format!("{} = {value}", key.name());
            assert_eq!(parse(&text), Err(ConfigError::WrongKind { key }), "{text}");
        }
    }
}

#[test]
fn the_ranges_are_those_of_the_decision() {
    assert_eq!((HISTORY_PAGE_SIZE.min, HISTORY_PAGE_SIZE.max), (1, 100));
    assert_eq!((RECHECK_MIN_MINUTES.min, RECHECK_MAX_MINUTES.max), (5, 45));
    assert_eq!((UNLOCK_BUDGET_MS.min, UNLOCK_BUDGET_MS.max), (250, 3000));
}

#[test]
fn a_shortest_wait_longer_than_the_longest_is_refused() {
    assert_eq!(
        parse("recheck_min_minutes = 30\nrecheck_max_minutes = 20"),
        Err(ConfigError::RecheckOrder)
    );
    // Against the default of the other end too.
    assert_eq!(
        parse("recheck_max_minutes = 10"),
        Err(ConfigError::RecheckOrder)
    );
    assert_eq!(
        parse("recheck_min_minutes = 20\nrecheck_max_minutes = 20").map(|s| s.recheck_minutes()),
        Ok((20, 20))
    );
}

#[test]
fn node_addresses_are_kept_in_their_order() {
    let second = NODE.replace("4003", "4004");
    let text = format!("node_addresses = [\"{NODE}\", \"{second}\"]");
    let settings = parse(&text).expect("two addresses are valid");
    assert_eq!(settings.node_addresses(), [NODE.to_owned(), second]);
}

#[test]
fn an_empty_list_of_addresses_is_refused() {
    assert_eq!(parse("node_addresses = []"), Err(ConfigError::NoAddress));
}

#[test]
fn more_addresses_than_the_cap_are_refused() {
    let list: Vec<String> = (0..=MAX_NODE_ADDRESSES)
        .map(|port| format!("\"{}\"", NODE.replace("4003", &format!("{}", 5000 + port))))
        .collect();
    let text = format!("node_addresses = [{}]", list.join(", "));
    assert_eq!(
        parse(&text),
        Err(ConfigError::TooManyAddresses {
            max: MAX_NODE_ADDRESSES
        })
    );
    let at_cap = format!(
        "node_addresses = [{}]",
        list[..MAX_NODE_ADDRESSES].join(", ")
    );
    assert_eq!(
        parse(&at_cap).map(|s| s.node_addresses().len()),
        Ok(MAX_NODE_ADDRESSES)
    );
}

#[test]
fn an_address_named_twice_is_refused() {
    let text = format!("node_addresses = [\"{NODE}\", \"{NODE}\"]");
    assert_eq!(parse(&text), Err(ConfigError::DuplicateAddress));
}

#[test]
fn an_address_the_check_refuses_is_a_bad_address() {
    assert_eq!(
        parse("node_addresses = [\"/ip4/127.0.0.1/tcp/4003\"]"),
        Err(ConfigError::BadAddress)
    );
}

#[test]
fn addresses_of_the_wrong_kind_are_refused() {
    let wrong = ConfigError::WrongKind {
        key: Key::NodeAddresses,
    };
    for value in [format!("\"{NODE}\""), "[1]".to_owned(), "4".to_owned()] {
        let text = format!("node_addresses = {value}");
        assert_eq!(parse(&text), Err(wrong), "{text}");
    }
}
