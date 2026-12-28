// SPDX-License-Identifier: AGPL-3.0-only
//! The choices of the settings pages and their settings file: the last messages
//! of the chat list, and the senders of a chat.

use std::path::Path;

use pigeon_platform::data_dir::private_tempdir;
use pigeon_platform::key_files::update_settings_file;
use pigeon_test_support::files;

use super::SettingsChoice;
use crate::backend::settings::{LIMITS, load};
use crate::model::settings::Settings;
use crate::port::choice::ChoiceStore;
use crate::port::language::NotKept;
use crate::port::senders::SenderPlace;

#[test]
fn the_last_messages_are_shown_until_the_person_hides_them_and_a_new_start_keeps_the_choice() {
    let guard = private_tempdir().expect("a private folder");
    let folder = std::fs::canonicalize(guard.path()).expect("resolved");
    let place = SettingsChoice::previews(folder.clone(), &load(&folder).expect("defaults"));
    assert!(place.value());

    for shown in [false, true] {
        assert_eq!(place.keep(shown), Ok(()));
        assert_eq!(place.value(), shown);
        let settings = load(&folder).expect("loads");
        assert_eq!(
            SettingsChoice::previews(folder.clone(), &settings).value(),
            shown
        );
    }
}

#[test]
fn a_choice_about_the_last_messages_that_cannot_be_written_changes_nothing() {
    let guard = private_tempdir().expect("a private folder");
    let folder = std::fs::canonicalize(guard.path()).expect("resolved");
    let place = SettingsChoice::previews(folder.clone(), &Settings::defaults(&LIMITS));
    // A file that breaks a rule is never rewritten.
    assert_eq!(place.keep(true), Ok(()));
    files::write(folder.join("settings.toml"), "history_page_size = 0\n").expect("write");

    assert_eq!(place.keep(false), Err(NotKept));
    assert_eq!(written(&folder), "history_page_size = 0\n");

    assert!(place.value());
}

#[test]
fn the_sender_stands_at_the_last_message_until_the_person_chooses_and_a_new_start_keeps_it() {
    let guard = private_tempdir().expect("a private folder");
    let folder = std::fs::canonicalize(guard.path()).expect("resolved");
    let store = SettingsChoice::senders(folder.clone(), &load(&folder).expect("defaults"));
    assert_eq!(store.value(), SenderPlace::Last);

    for place in SenderPlace::ALL {
        assert_eq!(store.keep(place), Ok(()));
        assert_eq!(store.value(), place);
        let settings = load(&folder).expect("loads");
        let next_start = SettingsChoice::senders(folder.clone(), &settings);
        assert_eq!(next_start.value(), place);
    }
}

#[test]
fn a_choice_about_the_senders_that_cannot_be_written_changes_nothing() {
    let guard = private_tempdir().expect("a private folder");
    let folder = std::fs::canonicalize(guard.path()).expect("resolved");
    let store = SettingsChoice::senders(folder.clone(), &Settings::defaults(&LIMITS));
    assert_eq!(store.keep(SenderPlace::First), Ok(()));
    // A file that breaks a rule is never rewritten.
    files::write(folder.join("settings.toml"), "sender_place = \"none\"\n").expect("write");

    assert_eq!(store.keep(SenderPlace::Each), Err(NotKept));
    assert_eq!(written(&folder), "sender_place = \"none\"\n");

    assert_eq!(store.value(), SenderPlace::First);
}

/// The bytes of a settings file that names both choices.
fn file_of(shown: bool, place: &str) -> String {
    format!("chat_previews = {shown}\nhistory_page_size = 20\nsender_place = \"{place}\"\n")
}

/// Puts `text` in the settings file of `folder`, owner-only, the way the
/// platform writes it.
fn plant(folder: &Path, text: &str) {
    update_settings_file(folder, |_| Ok::<_, ()>(text.as_bytes().to_vec())).expect("plant");
}

/// The bytes of the settings file in `folder`.
fn written(folder: &Path) -> String {
    files::read_to_string(folder.join("settings.toml")).expect("the file")
}

#[test]
fn a_file_with_both_choices_is_read_and_written_with_these_bytes() {
    let guard = private_tempdir().expect("a private folder");
    let folder = std::fs::canonicalize(guard.path()).expect("resolved");
    for shown in [true, false] {
        for (place, tag) in [
            (SenderPlace::Each, "each"),
            (SenderPlace::First, "first"),
            (SenderPlace::Last, "last"),
        ] {
            plant(&folder, &file_of(shown, tag));
            let settings = load(&folder).expect("loads");
            let previews = SettingsChoice::previews(folder.clone(), &settings);
            let senders = SettingsChoice::senders(folder.clone(), &settings);
            assert_eq!((previews.value(), senders.value()), (shown, place));

            // Each choice writes its own key and no other.
            assert_eq!(previews.keep(!shown), Ok(()));
            assert_eq!(written(&folder), file_of(!shown, tag));
            assert_eq!(senders.keep(SenderPlace::First), Ok(()));
            assert_eq!(written(&folder), file_of(!shown, "first"));
        }
    }
}
