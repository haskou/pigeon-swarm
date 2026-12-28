// SPDX-License-Identifier: AGPL-3.0-only
//! Each rule of the settings file, one key at a time.

use super::{
    ConfigError, Key, Language, Limits, MAX_LEN, MAX_NODE_ADDRESSES, NodeListError,
    RECHECK_CEILING_MINUTES, Range, Settings, verified, with_chat_previews, with_language,
    with_node_addresses, with_sender_place,
};
use crate::port::senders::SenderPlace;

/// A node address of the form the tests accept.
const NODE: &str =
    "/ip4/127.0.0.1/tcp/4003/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA";

/// The check of the form of an address in these tests: a text that names a
/// peer. The real check is that of the account library, in the backend.
fn names_a_peer(text: &str) -> bool {
    text.contains("/p2p/")
}

/// Limits of these tests only: the rules are tested on numbers given to
/// them, never on the ones the backend takes from the account library.
fn limits() -> Limits {
    Limits::new(
        Range {
            min: 2,
            max: 90,
            default: 30,
        },
        6,
        (12, 40),
        Range {
            min: 300,
            max: 2500,
            default: 900,
        },
    )
}

fn parse(text: &str) -> Result<Settings, ConfigError> {
    Settings::parse(text.as_bytes(), &limits(), names_a_peer)
}

fn defaults() -> Settings {
    Settings::defaults(&limits())
}

/// The number keys and their ranges.
fn numbers() -> [(Key, Range); 4] {
    let limits = limits();
    [
        (Key::HistoryPageSize, limits.history_page_size),
        (Key::RecheckMinMinutes, limits.recheck_min_minutes),
        (Key::RecheckMaxMinutes, limits.recheck_max_minutes),
        (Key::UnlockBudgetMs, limits.unlock_budget_ms),
    ]
}

/// The value `settings` has for the number key `key`.
fn value_of(settings: &Settings, key: Key) -> Option<u32> {
    match key {
        Key::HistoryPageSize => Some(settings.history_page_size()),
        Key::RecheckMinMinutes => Some(settings.recheck_minutes().0),
        Key::RecheckMaxMinutes => Some(settings.recheck_minutes().1),
        Key::UnlockBudgetMs => Some(settings.unlock_budget_ms()),
        Key::NodeAddresses | Key::Language | Key::ChatPreviews | Key::SenderPlace => None,
    }
}

#[test]
fn an_empty_file_gives_every_default_and_no_node() {
    let settings = parse("").expect("an empty file is valid");
    assert_eq!(settings, defaults());
    assert_eq!(settings.node_addresses(), Vec::<String>::new());
    assert_eq!(settings.history_page_size(), 30);
    assert_eq!(settings.recheck_minutes(), (12, 40));
    assert_eq!(settings.unlock_budget_ms(), 900);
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
            "unlock_budget_ms",
            "language",
            "chat_previews",
            "sender_place"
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
    assert_eq!(parse(&at_cap), Ok(defaults()));
    let over = "#".repeat(MAX_LEN + 1);
    assert_eq!(parse(&over), Err(ConfigError::TooLarge));
}

#[test]
fn bytes_that_are_not_utf8_are_refused() {
    assert_eq!(
        Settings::parse(b"history_page_size = 3\xff", &limits(), names_a_peer),
        Err(ConfigError::NotUtf8)
    );
}

#[test]
fn each_number_takes_both_ends_of_its_range() {
    for (key, range) in numbers() {
        for value in [range.min, range.max] {
            // The two waits of the re-check must stay in order.
            let text = match key {
                Key::RecheckMinMinutes => {
                    format!(
                        "{} = {value}\nrecheck_max_minutes = {RECHECK_CEILING_MINUTES}",
                        key.name()
                    )
                }
                Key::RecheckMaxMinutes => {
                    format!(
                        "{} = {value}\nrecheck_min_minutes = {}",
                        key.name(),
                        limits().recheck_min_minutes.min
                    )
                }
                Key::NodeAddresses
                | Key::HistoryPageSize
                | Key::UnlockBudgetMs
                | Key::Language
                | Key::ChatPreviews
                | Key::SenderPlace => {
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
    for (key, range) in numbers() {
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
    for (key, _range) in numbers() {
        for value in ["\"10\"", "10.0", "true", "[10]"] {
            let text = format!("{} = {value}", key.name());
            assert_eq!(parse(&text), Err(ConfigError::WrongKind { key }), "{text}");
        }
    }
}

#[test]
fn the_ranges_are_the_ones_given_with_the_client_ceiling_on_the_rechecks() {
    let limits = limits();

    assert_eq!(
        limits.history_page_size,
        Range {
            min: 2,
            max: 90,
            default: 30
        }
    );
    assert_eq!(
        limits.recheck_min_minutes,
        Range {
            min: 6,
            max: RECHECK_CEILING_MINUTES,
            default: 12
        }
    );
    assert_eq!(
        limits.recheck_max_minutes,
        Range {
            min: 6,
            max: RECHECK_CEILING_MINUTES,
            default: 40
        }
    );
    assert_eq!(
        limits.unlock_budget_ms,
        Range {
            min: 300,
            max: 2500,
            default: 900
        }
    );
}

#[test]
fn the_ceiling_of_the_rechecks_is_the_widest_interval_of_the_decision() {
    assert_eq!(RECHECK_CEILING_MINUTES, 45);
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

// ---- the last messages of the chat list ----

#[test]
fn the_last_messages_are_shown_unless_the_file_hides_them() {
    assert!(defaults().chat_previews());
    for (text, shown) in [
        ("", true),
        ("chat_previews = true", true),
        ("chat_previews = false", false),
    ] {
        let read = parse(text).map(|settings| settings.chat_previews());
        assert_eq!(read, Ok(shown), "{text}");
    }
}

#[test]
fn a_choice_about_the_last_messages_that_is_no_boolean_is_the_wrong_kind() {
    let wrong = ConfigError::WrongKind {
        key: Key::ChatPreviews,
    };
    for value in ["1", "0", "\"false\"", "[false]"] {
        let text = format!("chat_previews = {value}");
        assert_eq!(parse(&text), Err(wrong), "{text}");
    }
}

#[test]
fn the_language_and_the_last_messages_are_each_written_without_the_other() {
    let keep = |current: &str, shown| {
        with_chat_previews(Some(current.as_bytes()), shown, &limits(), names_a_peer).unwrap()
    };
    let hidden = keep(&full_file(Some("es")), false);
    let read = Settings::parse(&hidden, &limits(), names_a_peer).unwrap();
    let before = parse(&full_file(Some("es"))).unwrap();
    assert!(!read.chat_previews());
    assert_eq!(read.language(), Some(Language::Spanish));
    assert_eq!(read.node_addresses(), before.node_addresses());
    assert_eq!(read.history_page_size(), before.history_page_size());
    assert_eq!(read.recheck_minutes(), before.recheck_minutes());
    assert_eq!(read.unlock_budget_ms(), before.unlock_budget_ms());

    let spoken = with_language(Some(&hidden), Language::English, &limits(), names_a_peer).unwrap();
    let read = Settings::parse(&spoken, &limits(), names_a_peer).unwrap();
    assert_eq!(read.language(), Some(Language::English));
    assert!(!read.chat_previews());
}

// ---- the sender in a chat ----

fn bad_place() -> ConfigError {
    ConfigError::BadSenderPlace {
        key: Key::SenderPlace,
        allowed: ["each", "first", "last"],
    }
}

#[test]
fn the_sender_stands_at_the_last_message_unless_the_file_names_another_place() {
    for (text, place) in [
        ("", SenderPlace::Last),
        ("sender_place = \"each\"", SenderPlace::Each),
        ("sender_place = \"first\"", SenderPlace::First),
        ("sender_place = \"last\"", SenderPlace::Last),
    ] {
        let read = parse(text).map(|settings| settings.sender_place());
        assert_eq!(read, Ok(place), "{text}");
    }
}

#[test]
fn every_other_spelling_of_a_place_is_refused_with_the_three_values() {
    for value in ["Last", "LAST", "last ", " last", "", "all", "none"] {
        let text = format!("sender_place = \"{value}\"");
        assert_eq!(parse(&text), Err(bad_place()), "{text}");
    }
    let wrong = ConfigError::WrongKind {
        key: Key::SenderPlace,
    };
    for value in ["1", "true", "[\"last\"]"] {
        let text = format!("sender_place = {value}");
        assert_eq!(parse(&text), Err(wrong), "{text}");
    }
}

#[test]
fn a_place_is_written_and_every_other_value_stays() {
    let current = format!("{}chat_previews = false\n", full_file(Some("es")));
    let before = parse(&current).unwrap();
    for place in SenderPlace::ALL {
        let bytes = Some(current.as_bytes());
        let written = with_sender_place(bytes, place, &limits(), names_a_peer).unwrap();
        let after = Settings::parse(&written, &limits(), names_a_peer).unwrap();
        assert_eq!(after.sender_place(), place);
        let expected = Settings {
            sender_place: place,
            ..before.clone()
        };
        assert_eq!(after, expected);
    }
}

// ---- the language ----

/// A file that names every other key, so a rewrite shows what it keeps.
fn full_file(language: Option<&str>) -> String {
    let language = language.map_or_else(String::new, |tag| format!("language = \"{tag}\"\n"));
    format!(
        "node_addresses = [\"{NODE}\"]\nhistory_page_size = 20\nrecheck_min_minutes = 10\n\
         recheck_max_minutes = 30\nunlock_budget_ms = 1500\n{language}"
    )
}

fn bad_language() -> ConfigError {
    ConfigError::BadLanguage {
        key: Key::Language,
        allowed: ["en", "es"],
    }
}

#[test]
fn a_file_with_no_language_names_none() {
    assert_eq!(parse("").unwrap().language(), None);
    assert_eq!(parse("history_page_size = 5").unwrap().language(), None);
}

#[test]
fn the_two_languages_are_read_as_written() {
    assert_eq!(
        parse("language = \"en\"").unwrap().language(),
        Some(Language::English)
    );
    assert_eq!(
        parse("language = \"es\"").unwrap().language(),
        Some(Language::Spanish)
    );
}

#[test]
fn every_other_spelling_of_a_language_is_refused_with_both_values() {
    for value in [
        "EN", "Es", "en-US", "es-ES", "fr", "", "en ", " en", "english", "en\\n",
    ] {
        let text = format!("language = \"{value}\"");
        assert_eq!(parse(&text), Err(bad_language()), "{text}");
    }
}

#[test]
fn a_language_that_is_not_a_string_is_the_wrong_kind() {
    let wrong = ConfigError::WrongKind { key: Key::Language };
    for value in ["1", "true", "[\"en\"]", "1.5"] {
        let text = format!("language = {value}");
        assert_eq!(parse(&text), Err(wrong), "{text}");
    }
}

#[test]
fn a_language_named_twice_is_malformed() {
    assert_eq!(
        parse("language = \"en\"\nlanguage = \"es\""),
        Err(ConfigError::Malformed)
    );
}

#[test]
fn a_language_set_in_no_file_is_a_file_of_that_one_key() {
    let bytes = with_language(None, Language::Spanish, &limits(), names_a_peer).unwrap();

    assert_eq!(bytes, b"language = \"es\"\n");
}

#[test]
fn setting_the_language_keeps_every_other_value() {
    let current = full_file(None);
    let before = parse(&current).unwrap();

    let bytes = with_language(
        Some(current.as_bytes()),
        Language::Spanish,
        &limits(),
        names_a_peer,
    )
    .unwrap();

    let after = Settings::parse(&bytes, &limits(), names_a_peer).unwrap();
    assert_eq!(after.language(), Some(Language::Spanish));
    assert_eq!(after.node_addresses(), before.node_addresses());
    assert_eq!(after.history_page_size(), 20);
    assert_eq!(after.recheck_minutes(), (10, 30));
    assert_eq!(after.unlock_budget_ms(), 1500);
}

#[test]
fn setting_the_language_replaces_the_one_that_is_there() {
    for (old, new) in [
        ("en", Language::Spanish),
        ("es", Language::English),
        ("es", Language::Spanish),
    ] {
        let current = full_file(Some(old));

        let bytes = with_language(Some(current.as_bytes()), new, &limits(), names_a_peer).unwrap();

        let after = Settings::parse(&bytes, &limits(), names_a_peer).unwrap();
        assert_eq!(after.language(), Some(new), "{old}");
        assert_eq!(
            String::from_utf8(bytes)
                .unwrap()
                .matches("language")
                .count(),
            1,
            "{old}"
        );
    }
}

#[test]
fn a_current_file_that_breaks_a_rule_is_refused_and_not_repaired() {
    for (text, error) in [
        (
            "history_page_size = 0",
            ConfigError::OutOfRange {
                key: Key::HistoryPageSize,
                min: 2,
                max: 90,
            },
        ),
        ("password = 1", ConfigError::UnknownKey),
        ("language = \"fr\"", bad_language()),
        ("[unclosed", ConfigError::Malformed),
        (
            "recheck_min_minutes = 30\nrecheck_max_minutes = 20",
            ConfigError::RecheckOrder,
        ),
    ] {
        let refused = with_language(
            Some(text.as_bytes()),
            Language::Spanish,
            &limits(),
            names_a_peer,
        );

        assert_eq!(refused, Err(error), "{text}");
    }
    assert_eq!(
        with_language(
            Some(b"history_page_size = 3\xff"),
            Language::English,
            &limits(),
            names_a_peer
        ),
        Err(ConfigError::NotUtf8)
    );
}

#[test]
fn a_current_file_over_the_limit_is_refused() {
    let over = "#".repeat(MAX_LEN + 1);

    assert_eq!(
        with_language(
            Some(over.as_bytes()),
            Language::English,
            &limits(),
            names_a_peer
        ),
        Err(ConfigError::TooLarge)
    );
}

#[test]
fn an_address_the_check_refuses_in_the_current_file_is_refused() {
    let current = "node_addresses = [\"/ip4/127.0.0.1/tcp/4003\"]";

    assert_eq!(
        with_language(
            Some(current.as_bytes()),
            Language::English,
            &limits(),
            names_a_peer
        ),
        Err(ConfigError::BadAddress)
    );
}

#[test]
fn a_rendering_that_reads_back_the_same_is_kept_as_bytes() {
    let expected = Settings {
        language: Some(Language::Spanish),
        ..defaults()
    };

    assert_eq!(
        verified("language = \"es\"\n", &expected, &limits(), names_a_peer),
        Ok(b"language = \"es\"\n".to_vec())
    );
}

#[test]
fn a_rendering_that_reads_back_another_value_is_refused() {
    let expected = Settings {
        language: Some(Language::Spanish),
        ..defaults()
    };

    for (text, error) in [
        ("language = \"en\"\n", ConfigError::Malformed),
        ("", ConfigError::Malformed),
        (
            "language = \"es\"\nhistory_page_size = 7\n",
            ConfigError::Malformed,
        ),
        ("language = \"es\"\n[x]\n", ConfigError::UnknownKey),
    ] {
        assert_eq!(
            verified(text, &expected, &limits(), names_a_peer),
            Err(error),
            "{text:?}"
        );
    }
}

#[test]
fn a_rendering_over_the_limit_is_too_large() {
    let at_limit = format!("language = \"es\"\n{}", "#".repeat(MAX_LEN - 16));
    let over = format!("language = \"es\"\n{}", "#".repeat(MAX_LEN - 15));
    let expected = Settings {
        language: Some(Language::Spanish),
        ..defaults()
    };

    assert_eq!(at_limit.len(), MAX_LEN);
    assert_eq!(
        verified(&at_limit, &expected, &limits(), names_a_peer).map(|bytes| bytes.len()),
        Ok(MAX_LEN)
    );
    assert_eq!(
        verified(&over, &expected, &limits(), names_a_peer),
        Err(ConfigError::TooLarge)
    );
}

#[test]
fn the_text_of_an_error_names_the_rule_and_holds_no_text_of_the_file() {
    let errors = [
        ConfigError::TooLarge,
        ConfigError::NotUtf8,
        ConfigError::Malformed,
        ConfigError::UnknownKey,
        ConfigError::WrongKind { key: Key::Language },
        ConfigError::OutOfRange {
            key: Key::HistoryPageSize,
            min: 1,
            max: 100,
        },
        ConfigError::RecheckOrder,
        ConfigError::NoAddress,
        ConfigError::TooManyAddresses { max: 4 },
        ConfigError::DuplicateAddress,
        ConfigError::BadAddress,
        bad_language(),
    ];
    let texts: Vec<String> = errors.iter().map(ToString::to_string).collect();

    assert!(texts.iter().all(|text| !text.is_empty()), "{texts:?}");
    let mut distinct = texts.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), texts.len(), "{texts:?}");
    assert!(texts[4].contains("language"), "{}", texts[4]);
    assert!(
        texts[5].contains("history_page_size")
            && texts[5].contains('1')
            && texts[5].contains("100"),
        "{}",
        texts[5]
    );
    assert!(
        texts[11].contains("language") && texts[11].contains("en") && texts[11].contains("es"),
        "{}",
        texts[11]
    );
}

fn range(min: u32, max: u32, default: u32) -> Range {
    Range { min, max, default }
}

#[test]
fn limits_whose_defaults_lie_inside_their_ranges_are_made() {
    let made = Limits::new(range(1, 100, 50), 5, (15, 45), range(250, 3000, 1000));

    assert_eq!(made.recheck_max_minutes.default, 45);
}

#[test]
#[should_panic(expected = "a default lies outside its range")]
fn a_history_default_outside_its_range_is_refused() {
    let _ = Limits::new(range(1, 100, 101), 5, (15, 45), range(250, 3000, 1000));
}

#[test]
#[should_panic(expected = "a default lies outside its range")]
fn a_budget_default_below_its_range_is_refused() {
    let _ = Limits::new(range(1, 100, 50), 5, (15, 45), range(250, 3000, 249));
}

#[test]
#[should_panic(expected = "not in order within floor and ceiling")]
fn recheck_defaults_below_the_floor_are_refused() {
    let _ = Limits::new(range(1, 100, 50), 5, (4, 45), range(250, 3000, 1000));
}

#[test]
#[should_panic(expected = "not in order within floor and ceiling")]
fn a_default_longest_wait_above_the_client_ceiling_is_refused() {
    let _ = Limits::new(range(1, 100, 50), 5, (15, 46), range(250, 3000, 1000));
}

#[test]
#[should_panic(expected = "not in order within floor and ceiling")]
fn a_default_shortest_wait_above_the_default_longest_is_refused() {
    let _ = Limits::new(range(1, 100, 50), 5, (30, 20), range(250, 3000, 1000));
}

#[test]
fn every_error_says_its_rule_and_its_key_and_never_text_of_the_file() {
    let key = Key::HistoryPageSize;
    let cases = [
        (
            ConfigError::TooLarge,
            format!("the settings file is longer than {MAX_LEN} bytes"),
        ),
        (
            ConfigError::NotUtf8,
            "the settings file is not UTF-8 text".to_owned(),
        ),
        (
            ConfigError::Malformed,
            "the settings file is not a table of keys that each appear once".to_owned(),
        ),
        (
            ConfigError::UnknownKey,
            "the settings file has a key that is not a setting".to_owned(),
        ),
        (
            ConfigError::WrongKind { key },
            "the setting history_page_size has a value of the wrong kind".to_owned(),
        ),
        (
            ConfigError::OutOfRange {
                key,
                min: 2,
                max: 90,
            },
            "the setting history_page_size must be between 2 and 90".to_owned(),
        ),
        (
            ConfigError::RecheckOrder,
            "recheck_min_minutes is longer than recheck_max_minutes".to_owned(),
        ),
        (
            ConfigError::NoAddress,
            "node_addresses names no address".to_owned(),
        ),
        (
            ConfigError::TooManyAddresses { max: 4 },
            "node_addresses names more than 4 addresses".to_owned(),
        ),
        (
            ConfigError::DuplicateAddress,
            "node_addresses names an address twice".to_owned(),
        ),
        (
            ConfigError::BadAddress,
            "node_addresses has an address that is not a node address".to_owned(),
        ),
        (
            ConfigError::BadLanguage {
                key: Key::Language,
                allowed: ["en", "es"],
            },
            "the setting language must be \"en\" or \"es\"".to_owned(),
        ),
        (
            bad_place(),
            "the setting sender_place must be \"each\", \"first\" or \"last\"".to_owned(),
        ),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text, "{error:?}");
    }
}

/// A second node address of the form the tests accept.
const OTHER_NODE: &str =
    "/ip4/127.0.0.1/tcp/4004/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCvtNk4UufnuMtMkNfbPcwVXr";

#[test]
fn a_new_list_replaces_the_addresses_and_keeps_every_other_value() {
    let current = full_file(Some("es"));

    let bytes = with_node_addresses(
        Some(current.as_bytes()),
        &limits(),
        names_a_peer,
        |_listed| vec![OTHER_NODE.to_owned(), NODE.to_owned()],
    )
    .unwrap();

    let after = Settings::parse(&bytes, &limits(), names_a_peer).unwrap();
    assert_eq!(after.node_addresses(), [OTHER_NODE, NODE]);
    assert_eq!(after.language(), Some(Language::Spanish));
    assert_eq!(after.history_page_size(), 20);
    assert_eq!(after.recheck_minutes(), (10, 30));
    assert_eq!(after.unlock_budget_ms(), 1500);
}

#[test]
fn the_change_is_given_the_addresses_the_file_has() {
    let current = full_file(None);

    with_node_addresses(
        Some(current.as_bytes()),
        &limits(),
        names_a_peer,
        |listed| {
            assert_eq!(listed, [NODE]);
            listed.to_vec()
        },
    )
    .unwrap();
}

#[test]
fn a_file_without_the_key_or_without_a_file_has_no_addresses_to_change() {
    for current in [None, Some(&b"language = \"en\"\n"[..])] {
        let bytes = with_node_addresses(current, &limits(), names_a_peer, |listed| {
            assert_eq!(listed, Vec::<String>::new());
            vec![NODE.to_owned()]
        })
        .unwrap();
        let after = Settings::parse(&bytes, &limits(), names_a_peer).unwrap();
        assert_eq!(after.node_addresses(), [NODE]);
    }
}

#[test]
fn a_new_list_that_breaks_the_rule_of_the_key_is_refused_and_never_shortened() {
    let current = full_file(None);
    let five: Vec<String> = (0..=MAX_NODE_ADDRESSES)
        .map(|port| format!("/ip4/127.0.0.1/tcp/{}/p2p/x", port + 1))
        .collect();
    let cases = [
        (Vec::new(), ConfigError::NoAddress),
        (
            vec![NODE.to_owned(), NODE.to_owned()],
            ConfigError::DuplicateAddress,
        ),
        (
            vec!["/ip4/127.0.0.1/tcp/4003".to_owned()],
            ConfigError::BadAddress,
        ),
        (
            five,
            ConfigError::TooManyAddresses {
                max: MAX_NODE_ADDRESSES,
            },
        ),
    ];
    for (list, expected) in cases {
        assert_eq!(
            with_node_addresses(Some(current.as_bytes()), &limits(), names_a_peer, |_| list),
            Err(NodeListError::New(expected))
        );
    }
}

#[test]
fn a_current_file_that_breaks_a_rule_is_refused_before_the_change_is_asked() {
    let current = "node_addresses = [\"/ip4/127.0.0.1/tcp/4003\"]";

    let result = with_node_addresses(Some(current.as_bytes()), &limits(), names_a_peer, |_| {
        panic!("the change must not be asked")
    });

    assert_eq!(result, Err(NodeListError::Current(ConfigError::BadAddress)));
}

#[test]
fn a_current_file_with_too_many_addresses_is_broken_and_not_full() {
    let five: Vec<String> = (0..=MAX_NODE_ADDRESSES)
        .map(|port| format!("\"/ip4/127.0.0.1/tcp/{}/p2p/x\"", port + 1))
        .collect();
    let current = format!("node_addresses = [{}]", five.join(", "));

    let result = with_node_addresses(
        Some(current.as_bytes()),
        &limits(),
        names_a_peer,
        <[String]>::to_vec,
    );

    assert_eq!(
        result,
        Err(NodeListError::Current(ConfigError::TooManyAddresses {
            max: MAX_NODE_ADDRESSES,
        }))
    );
}
