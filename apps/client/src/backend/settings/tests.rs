// SPDX-License-Identifier: AGPL-3.0-only
//! The settings, checked with the account library.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pigeon_platform::data_dir::private_tempdir;
use pigeon_platform::key_files::{SettingsFileError, update_settings_file};
use pigeon_sdk::handle::{
    DEFAULT_HISTORY_PAGE_SIZE, HistoryPageSize, MAX_HISTORY_PAGE_SIZE, MIN_HISTORY_PAGE_SIZE,
};
use pigeon_sdk::own_recheck::RecheckSettingsError;
use pigeon_sdk::own_recheck::{DEFAULT_RECHECK_MAXIMUM, DEFAULT_RECHECK_MINIMUM, RECHECK_FLOOR};
use pigeon_sdk::{RecheckSettings, UnlockBudget};
use pigeon_test_support::files;

use super::super::sdk_first_run::{BackendStartError, read_settings};
use super::{
    LIMITS, LibraryRefusal, LibrarySettings, LoadError, SaveError, budget_from, load, parse,
    save_language,
};
use crate::model::settings::{
    ConfigError, Key, Language, Limits, RECHECK_CEILING_MINUTES, Range, Settings,
};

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
    let settings = parse(b"").expect("an empty file is valid");

    let budget = budget_from(&settings).expect("the default is in range");

    assert_eq!(budget.get(), UnlockBudget::DEFAULT.get());
}

#[test]
fn a_budget_in_range_is_the_budget_the_library_gets_not_the_default() {
    let one_more = UnlockBudget::DEFAULT.get() + Duration::from_millis(500);
    for wait in [UnlockBudget::MIN, one_more, UnlockBudget::MAX] {
        let text = format!("unlock_budget_ms = {}", wait.as_millis());
        let settings = parse(text.as_bytes()).expect("the budget is in range");

        let budget = budget_from(&settings).expect("the library takes the budget");

        assert_eq!(budget.get(), wait);
    }
}

#[test]
fn a_budget_outside_the_library_range_is_a_typed_error_naming_both_ends() {
    let (least, most) = (UnlockBudget::MIN.as_millis(), UnlockBudget::MAX.as_millis());
    let refused = ConfigError::OutOfRange {
        key: Key::UnlockBudgetMs,
        min: u32::try_from(least).expect("fits"),
        max: u32::try_from(most).expect("fits"),
    };
    for millis in [least - 1, most + 1] {
        let text = format!("unlock_budget_ms = {millis}");

        assert_eq!(parse(text.as_bytes()), Err(refused), "{text}");
    }
}

/// The whole minutes of a wait, as the model counts them.
fn whole_minutes(wait: Duration) -> u32 {
    assert_eq!(wait.as_secs() % 60, 0, "{wait:?} is not whole minutes");
    u32::try_from(wait.as_secs() / 60).expect("fits")
}

#[test]
fn every_range_and_default_of_the_model_is_the_value_of_the_library() {
    let limits = LIMITS;
    let page = |rows: usize| u32::try_from(rows).expect("fits");
    let millis = |wait: Duration| u32::try_from(wait.as_millis()).expect("fits");

    let history = limits.history_page_size;
    assert_eq!(history.min, page(MIN_HISTORY_PAGE_SIZE));
    assert_eq!(history.max, page(MAX_HISTORY_PAGE_SIZE));
    assert_eq!(history.default, page(DEFAULT_HISTORY_PAGE_SIZE));
    let budget = limits.unlock_budget_ms;
    assert_eq!(budget.min, millis(UnlockBudget::MIN));
    assert_eq!(budget.max, millis(UnlockBudget::MAX));
    assert_eq!(budget.default, millis(UnlockBudget::DEFAULT.get()));
    let shortest = limits.recheck_min_minutes;
    let longest = limits.recheck_max_minutes;
    assert_eq!(shortest.min, whole_minutes(RECHECK_FLOOR));
    assert_eq!(longest.min, whole_minutes(RECHECK_FLOOR));
    assert_eq!(shortest.default, whole_minutes(DEFAULT_RECHECK_MINIMUM));
    assert_eq!(longest.default, whole_minutes(DEFAULT_RECHECK_MAXIMUM));
    assert_eq!(shortest.max, RECHECK_CEILING_MINUTES);
    assert_eq!(longest.max, RECHECK_CEILING_MINUTES);
}

#[test]
fn the_default_rechecks_of_the_model_are_the_default_settings_of_the_library() {
    let (shortest, longest) = Settings::defaults(&LIMITS).recheck_minutes();
    let library = RecheckSettings::default();

    assert_eq!(library.minimum(), Duration::from_mins(u64::from(shortest)));
    assert_eq!(library.maximum(), Duration::from_mins(u64::from(longest)));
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

    assert_eq!(
        load(&profile.dir).expect("defaults"),
        Settings::defaults(&LIMITS)
    );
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

    assert!(
        matches!(error, SaveError::Current(LoadError::Invalid(_))),
        "{error:?}"
    );
    assert_eq!(bytes_of(&file_of(&profile)), b"history_page_size = 0\n");
}

#[test]
fn an_address_the_library_refuses_is_not_rewritten() {
    let profile = profile();
    plant(&profile, "node_addresses = [\"/ip4/127.0.0.1/tcp/4003\"]\n");

    let error = save_language(&profile.dir, Language::Spanish).expect_err("refused");

    assert!(
        matches!(
            error,
            SaveError::Current(LoadError::Invalid(ConfigError::BadAddress))
        ),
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
            SaveError::Current(LoadError::File(SettingsFileError::OpenToOthers {
                mode: 0o644
            }))
        ),
        "{error:?}"
    );
    assert_eq!(bytes_of(&file_of(&profile)), b"history_page_size = 7\n");
}

#[test]
fn the_errors_say_what_failed_and_chain_to_their_cause() {
    use std::error::Error as _;

    let load_error = LoadError::Invalid(ConfigError::BadAddress);
    let save_error = SaveError::from(LoadError::File(SettingsFileError::Link));

    assert_eq!(load_error.to_string(), "the settings file breaks a rule");
    assert_eq!(save_error.to_string(), "the settings file was refused");
    assert_eq!(
        save_error.source().map(ToString::to_string),
        Some(SettingsFileError::Link.to_string())
    );
    assert_eq!(
        SaveError::TooLarge.to_string(),
        "the new settings file would be too long"
    );
    assert_eq!(
        load_error.source().map(ToString::to_string),
        Some(ConfigError::BadAddress.to_string())
    );
    assert!(SaveError::TooLarge.source().is_none());
}

#[test]
fn the_start_takes_the_values_of_the_settings_file_of_the_folder() {
    let profile = profile();
    plant(
        &profile,
        "unlock_budget_ms = 1500\nhistory_page_size = 20\n\
         recheck_min_minutes = 10\nrecheck_max_minutes = 30\n",
    );

    let (_, library) = read_settings(&profile.dir).expect("the file is valid");

    assert_eq!(library.unlock_budget.get(), Duration::from_millis(1500));
    assert_eq!(library.history_page.rows(), 20);
    assert_eq!(library.recheck.minimum(), Duration::from_mins(10));
    assert_eq!(library.recheck.maximum(), Duration::from_mins(30));
}

#[test]
fn the_start_of_a_folder_with_no_file_takes_the_defaults_of_the_library() {
    let profile = profile();

    let (_, library) = read_settings(&profile.dir).expect("no file is valid");

    assert_eq!(library.unlock_budget, UnlockBudget::DEFAULT);
    assert_eq!(library.history_page, HistoryPageSize::default());
    assert_eq!(library.recheck, RecheckSettings::default());
}

#[test]
fn a_file_that_breaks_a_rule_stops_the_start_and_names_the_rule() {
    use pigeon_platform::error_chain::chain_text;

    let profile = profile();
    plant(&profile, "unlock_budget_ms = 100\n");

    let error = read_settings(&profile.dir).expect_err("refused");

    assert!(
        matches!(
            error,
            BackendStartError::Settings(LoadError::Invalid(ConfigError::OutOfRange {
                key: Key::UnlockBudgetMs,
                ..
            }))
        ),
        "{error:?}"
    );
    assert!(
        chain_text(&error).contains("unlock_budget_ms must be between 250 and 3000"),
        "{}",
        chain_text(&error)
    );
}

/// Limits wide enough that the parser takes values the library refuses.
fn wide() -> Limits {
    Limits::new(
        Range {
            min: 0,
            max: 1000,
            default: 50,
        },
        1,
        (15, 45),
        Range {
            min: 0,
            max: 10_000,
            default: 1000,
        },
    )
}

/// What the library makes of the file `text`, read with the wide limits.
fn library_of(text: &str) -> Result<LibrarySettings, LibraryRefusal> {
    let settings = Settings::parse(text.as_bytes(), &wide(), |_address| true)
        .expect("the wide limits take the file");
    LibrarySettings::of(&settings)
}

#[test]
fn a_value_the_library_refuses_is_a_refusal_that_names_its_key() {
    assert!(matches!(
        library_of("unlock_budget_ms = 100"),
        Err(LibraryRefusal::UnlockBudget(_))
    ));
    assert!(matches!(
        library_of("history_page_size = 0"),
        Err(LibraryRefusal::HistoryPage(_))
    ));
    assert!(matches!(
        library_of("recheck_min_minutes = 1"),
        Err(LibraryRefusal::Recheck(RecheckSettingsError::BelowFloor))
    ));
}

#[test]
fn a_refusal_of_the_library_stops_the_start_with_the_text_of_the_cause() {
    use pigeon_platform::error_chain::chain_text;

    let refusal = library_of("recheck_min_minutes = 1").expect_err("refused");

    let text = chain_text(&BackendStartError::Library(refusal));

    assert!(
        text.contains("the library refused the re-check minutes"),
        "{text}"
    );
    assert!(text.contains("below the protocol floor"), "{text}");
}
