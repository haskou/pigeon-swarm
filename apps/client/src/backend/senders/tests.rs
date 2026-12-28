// SPDX-License-Identifier: AGPL-3.0-only
//! The choice about the senders of a chat and its settings file.

use pigeon_platform::data_dir::private_tempdir;
use pigeon_test_support::files;

use super::SettingsSenders;
use crate::backend::settings::{LIMITS, load};
use crate::model::settings::Settings;
use crate::port::language::NotKept;
use crate::port::senders::{SenderPlace, SenderStore};

#[test]
fn the_sender_stands_at_the_last_message_until_the_person_chooses_and_a_new_start_keeps_it() {
    let guard = private_tempdir().expect("a private folder");
    let folder = std::fs::canonicalize(guard.path()).expect("resolved");
    let store = SettingsSenders::new(folder.clone(), &load(&folder).expect("defaults"));
    assert_eq!(store.place(), SenderPlace::Last);

    for place in SenderPlace::ALL {
        assert_eq!(store.keep(place), Ok(()));
        assert_eq!(store.place(), place);
        let settings = load(&folder).expect("loads");
        let next_start = SettingsSenders::new(folder.clone(), &settings);
        assert_eq!(next_start.place(), place);
    }
}

#[test]
fn a_choice_that_cannot_be_written_changes_nothing() {
    let guard = private_tempdir().expect("a private folder");
    let folder = std::fs::canonicalize(guard.path()).expect("resolved");
    let store = SettingsSenders::new(folder.clone(), &Settings::defaults(&LIMITS));
    assert_eq!(store.keep(SenderPlace::First), Ok(()));
    // A file that breaks a rule is never rewritten.
    files::write(folder.join("settings.toml"), "sender_place = \"none\"\n").expect("write");

    assert_eq!(store.keep(SenderPlace::Each), Err(NotKept));

    assert_eq!(store.place(), SenderPlace::First);
}
