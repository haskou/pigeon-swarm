// SPDX-License-Identifier: AGPL-3.0-only
//! The choice about the last messages of the chat list and its settings file.

use pigeon_platform::data_dir::private_tempdir;
use pigeon_test_support::files;

use super::SettingsPreviews;
use crate::backend::settings::{LIMITS, load};
use crate::model::settings::Settings;
use crate::port::language::NotKept;
use crate::port::previews::PreviewStore;

#[test]
fn the_last_messages_are_shown_until_the_person_hides_them_and_a_new_start_keeps_the_choice() {
    let guard = private_tempdir().expect("a private folder");
    let folder = std::fs::canonicalize(guard.path()).expect("resolved");
    let place = SettingsPreviews::new(folder.clone(), &load(&folder).expect("defaults"));
    assert!(place.shown());

    for shown in [false, true] {
        assert_eq!(place.keep(shown), Ok(()));
        assert_eq!(place.shown(), shown);
        let settings = load(&folder).expect("loads");
        assert_eq!(
            SettingsPreviews::new(folder.clone(), &settings).shown(),
            shown
        );
    }
}

#[test]
fn a_choice_that_cannot_be_written_changes_nothing() {
    let guard = private_tempdir().expect("a private folder");
    let folder = std::fs::canonicalize(guard.path()).expect("resolved");
    let place = SettingsPreviews::new(folder.clone(), &Settings::defaults(&LIMITS));
    // A file that breaks a rule is never rewritten.
    assert_eq!(place.keep(true), Ok(()));
    files::write(folder.join("settings.toml"), "history_page_size = 0\n").expect("write");

    assert_eq!(place.keep(false), Err(NotKept));

    assert!(place.shown());
}
