// SPDX-License-Identifier: AGPL-3.0-only
//! Which names read like the app or like a reserved name, and that a session has
//! one list of them.

use pigeon_sdk::HandleLimits;
use pigeon_sdk::linking_code::CheckCode;
use pigeon_sdk::profile::username::UsernameConfig;

use super::{APP, Reserved};
use crate::backend::chat::account::recording::account;

/// The names of a configuration that reserves "bobby" alone.
fn only_bobby() -> (UsernameConfig, Reserved) {
    let usernames = UsernameConfig::new(["bobby"], 600).expect("the list is valid");
    (usernames.clone(), Reserved::of(usernames))
}

#[test]
fn a_look_alike_of_the_app_or_of_a_reserved_name_imitates_it() {
    let names = Reserved::standard().expect("the list of the library is valid");
    let by = CheckCode::of(&account(1));
    let number = by.to_display_text();
    let own_start: String = number.chars().take(4).collect();
    for name in [
        APP.to_owned(),
        "Pigeon Swarm".to_owned(),
        "PigeonSwarm".to_owned(),
        "Pige0n Swarm".to_owned(),
        "Pigeon.Swarm".to_owned(),
        "Pig\u{435}on Sw\u{430}rm".to_owned(),
        "Pigeon\u{200b} Swarm".to_owned(),
        "Pigeon Swarm 1234".to_owned(),
        format!("Pigeon Swarm {own_start}"),
        "Pigeon".to_owned(),
        "Support".to_owned(),
        "Supp0rt".to_owned(),
        "Supp\u{43e}rt".to_owned(),
        "Sup.port".to_owned(),
        "Sup\u{200b}port".to_owned(),
        "Support 1234".to_owned(),
        format!("Support {own_start}"),
        "adm1n".to_owned(),
        "Administrator 9ZP4 E6WT B2NH J5RC".to_owned(),
        "administrat0r_9zp4e6wt".to_owned(),
        format!("Administrator {number}"),
        format!(
            "administrat0r_{}",
            number.replace(' ', "").to_lowercase().split_at(8).0
        ),
    ] {
        assert!(names.imitated(&name, &by), "{name:?}");
        assert!(names.chosen(&name, &by).imitates(), "{name:?}");
    }
}

#[test]
fn a_name_that_is_only_similar_imitates_nobody() {
    let names = Reserved::standard().expect("the list of the library is valid");
    let by = CheckCode::of(&account(1));
    for name in [
        "Ada",
        "Pigeons",
        "Swarm",
        "administration",
        "Rooted",
        "Supporter",
        "",
        "Pigeon Support",
    ] {
        assert!(!names.imitated(name, &by), "{name:?}");
        let chosen = names.chosen(name, &by);
        assert_eq!((chosen.text(), chosen.imitates()), (name, false));
    }
}

#[test]
fn the_library_and_the_mark_have_one_list() {
    let (usernames, names) = only_bobby();
    let by = CheckCode::of(&account(1));
    assert!(names.imitated("B0bby", &by));
    assert!(!names.imitated("Support", &by));
    let same = HandleLimits::default().with_usernames(usernames);
    assert_eq!(names.limits(), same);
    assert_ne!(names.limits(), HandleLimits::default());
}
