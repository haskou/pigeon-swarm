// SPDX-License-Identifier: AGPL-3.0-only
//! The choice of language kept in the settings file.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use pigeon_platform::data_dir::private_tempdir;
use pigeon_test_support::files;

use super::SettingsLanguage;
use crate::backend::settings::load;
use crate::port::language::{LanguageStore, NotKept};
use crate::text::Language;

/// A private profile folder and its resolved path.
struct Profile {
    _folder: tempfile::TempDir,
    dir: PathBuf,
}

fn profile() -> Profile {
    let folder = private_tempdir().expect("a private folder");
    let dir = std::fs::canonicalize(folder.path()).expect("resolved");
    Profile {
        _folder: folder,
        dir,
    }
}

/// The place for the profile, as the start builds it from the file it reads.
fn place(profile: &Profile) -> SettingsLanguage {
    let settings = load(&profile.dir).expect("the file loads");
    SettingsLanguage::new(profile.dir.clone(), &settings)
}

#[test]
fn a_profile_with_no_language_in_its_file_names_none() {
    let profile = profile();

    assert_eq!(place(&profile).saved(), None);
}

#[test]
fn the_choice_kept_is_the_saved_language_of_the_next_start() {
    let profile = profile();

    place(&profile)
        .keep(Language::SPANISH)
        .expect("the file is written");

    assert_eq!(place(&profile).saved(), Some(Language::SPANISH));
    assert_eq!(
        files::read(profile.dir.join("settings.toml")).expect("the file"),
        b"language = \"es\"\n"
    );
}

#[test]
fn every_language_of_the_client_has_a_value_in_the_file() {
    for language in Language::ALL {
        let profile = profile();

        place(&profile)
            .keep(*language)
            .expect("the file is written");

        assert_eq!(
            place(&profile).saved(),
            Some(*language),
            "{}",
            language.tag()
        );
    }
}

#[test]
fn a_file_open_to_others_keeps_nothing_and_is_not_rewritten() {
    let profile = profile();
    let file = profile.dir.join("settings.toml");
    files::write(&file, "history_page_size = 7\n").expect("write");
    files::set_permissions(&file, Permissions::from_mode(0o644)).expect("chmod");
    let place = SettingsLanguage::new(
        profile.dir.clone(),
        &crate::model::settings::Settings::defaults(&crate::backend::settings::LIMITS),
    );

    let result = place.keep(Language::SPANISH);

    assert_eq!(result, Err(NotKept));
    assert_eq!(
        files::read(&file).expect("the file"),
        b"history_page_size = 7\n"
    );
}
