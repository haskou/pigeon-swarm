// SPDX-License-Identifier: AGPL-3.0-only
//! The settings, checked with the account library.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pigeon_platform::data_dir::private_tempdir;
use pigeon_platform::key_files::{SettingsFileError, update_settings_file};
use pigeon_sdk::UnlockBudget;
use pigeon_test_support::files;

use super::{LoadError, SaveError, budget_from, load, parse, save_language};
use crate::model::settings::{ConfigError, Language, Settings, UNLOCK_BUDGET_MS};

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

// ---- the file of a profile folder ----

/// A private profile folder, as the client is given one.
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

fn file_of(profile: &Profile) -> PathBuf {
    profile.dir.join("settings.toml")
}

/// Puts `bytes` in the settings file of the folder, owner-only, the way the
/// platform writes it.
fn plant(profile: &Profile, bytes: &str) {
    update_settings_file(&profile.dir, |_current| {
        Ok::<_, ()>(bytes.as_bytes().to_vec())
    })
    .expect("plant");
}

fn bytes_of(path: &Path) -> Vec<u8> {
    files::read(path).expect("the file")
}

#[test]
fn a_folder_with_no_file_loads_every_default() {
    let profile = profile();

    assert_eq!(load(&profile.dir).expect("defaults"), Settings::default());
}

#[test]
fn a_file_of_the_folder_is_parsed_with_the_account_library() {
    let profile = profile();
    plant(
        &profile,
        &format!("language = \"es\"\nnode_addresses = [\"{NODE}\"]\n"),
    );

    let settings = load(&profile.dir).expect("loads");

    assert_eq!(settings.language(), Some(Language::Spanish));
    assert_eq!(settings.node_addresses(), [NODE.to_owned()]);
}

#[test]
fn a_file_that_breaks_a_rule_does_not_load() {
    let profile = profile();
    plant(&profile, "language = \"fr\"\n");

    let error = load(&profile.dir).expect_err("refused");

    assert!(
        matches!(error, LoadError::Invalid(ConfigError::BadLanguage { .. })),
        "{error:?}"
    );
}

#[test]
fn a_file_open_to_others_does_not_load() {
    let profile = profile();
    files::write(file_of(&profile), "language = \"es\"\n").expect("write");
    files::set_permissions(file_of(&profile), Permissions::from_mode(0o644)).expect("chmod");

    let error = load(&profile.dir).expect_err("refused");

    assert!(
        matches!(
            error,
            LoadError::File(SettingsFileError::OpenToOthers { mode: 0o644 })
        ),
        "{error:?}"
    );
}

#[test]
fn the_language_saved_is_the_language_loaded_after_a_restart() {
    let profile = profile();

    save_language(&profile.dir, Language::Spanish).expect("saved");

    assert_eq!(bytes_of(&file_of(&profile)), b"language = \"es\"\n");
    assert_eq!(
        load(&profile.dir).expect("loads").language(),
        Some(Language::Spanish)
    );
    save_language(&profile.dir, Language::English).expect("saved again");
    assert_eq!(
        load(&profile.dir).expect("loads").language(),
        Some(Language::English)
    );
}

#[test]
fn saving_the_language_keeps_every_other_key_of_the_file() {
    let profile = profile();
    plant(
        &profile,
        &format!(
            "node_addresses = [\"{NODE}\"]\nhistory_page_size = 20\nrecheck_min_minutes = 10\n\
             recheck_max_minutes = 30\nunlock_budget_ms = 1500\nlanguage = \"en\"\n"
        ),
    );
    let before = load(&profile.dir).expect("loads");

    save_language(&profile.dir, Language::Spanish).expect("saved");

    let after = load(&profile.dir).expect("loads");
    assert_eq!(after.language(), Some(Language::Spanish));
    assert_eq!(after.node_addresses(), before.node_addresses());
    assert_eq!(after.history_page_size(), 20);
    assert_eq!(after.recheck_minutes(), (10, 30));
    assert_eq!(after.unlock_budget_ms(), 1500);
}

#[test]
fn a_file_that_breaks_a_rule_is_not_rewritten() {
    let profile = profile();
    plant(&profile, "history_page_size = 0\n");

    let error = save_language(&profile.dir, Language::Spanish).expect_err("refused");

    assert!(matches!(error, SaveError::Invalid(_)), "{error:?}");
    assert_eq!(bytes_of(&file_of(&profile)), b"history_page_size = 0\n");
}

#[test]
fn an_address_the_library_refuses_is_not_rewritten() {
    let profile = profile();
    plant(&profile, "node_addresses = [\"/ip4/127.0.0.1/tcp/4003\"]\n");

    let error = save_language(&profile.dir, Language::Spanish).expect_err("refused");

    assert!(
        matches!(error, SaveError::Invalid(ConfigError::BadAddress)),
        "{error:?}"
    );
}

#[test]
fn a_file_open_to_others_is_not_rewritten() {
    let profile = profile();
    files::write(file_of(&profile), "history_page_size = 7\n").expect("write");
    files::set_permissions(file_of(&profile), Permissions::from_mode(0o644)).expect("chmod");

    let error = save_language(&profile.dir, Language::Spanish).expect_err("refused");

    assert!(
        matches!(
            error,
            SaveError::File(SettingsFileError::OpenToOthers { mode: 0o644 })
        ),
        "{error:?}"
    );
    assert_eq!(bytes_of(&file_of(&profile)), b"history_page_size = 7\n");
}

#[test]
fn the_errors_say_what_failed_and_chain_to_their_cause() {
    use std::error::Error as _;

    let load_error = LoadError::Invalid(ConfigError::BadAddress);
    let save_error = SaveError::File(SettingsFileError::Link);

    assert_eq!(load_error.to_string(), "the settings file breaks a rule");
    assert_eq!(save_error.to_string(), "the settings file was refused");
    assert_eq!(
        SaveError::TooLarge.to_string(),
        "the new settings file would be too long"
    );
    assert_eq!(
        load_error.source().map(ToString::to_string),
        Some(ConfigError::BadAddress.to_string())
    );
    assert!(save_error.source().is_some());
    assert!(SaveError::TooLarge.source().is_none());
}
