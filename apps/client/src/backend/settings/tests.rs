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
use pigeon_sdk::node_address::KnownNode;
use pigeon_sdk::own_recheck::RecheckSettingsError;
use pigeon_sdk::own_recheck::{DEFAULT_RECHECK_MAXIMUM, DEFAULT_RECHECK_MINIMUM, RECHECK_FLOOR};
use pigeon_sdk::{MIN_RETENTION_ROWS, RecheckSettings, UnlockBudget};
use pigeon_test_support::files;

use super::super::sdk_first_run::{BackendStartError, read_settings};
use super::{
    LIMITS, LibraryRefusal, LibrarySettings, LoadError, SaveError, budget_from, load, parse,
    remove_node_address, save_language, save_node_addresses,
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
    assert_eq!(history.max, 99);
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
fn a_page_of_the_history_is_smaller_than_any_retention_and_than_the_limit_of_the_library() {
    let most = LIMITS.history_page_size.max;
    let library = u32::try_from(MAX_HISTORY_PAGE_SIZE).expect("fits");
    assert!(most < MIN_RETENTION_ROWS && most <= library);

    assert!(parse(format!("history_page_size = {most}").as_bytes()).is_ok());
    let text = format!("history_page_size = {MIN_RETENTION_ROWS}");
    let refused = ConfigError::OutOfRange {
        key: Key::HistoryPageSize,
        min: 1,
        max: most,
    };
    assert_eq!(parse(text.as_bytes()), Err(refused));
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

// ---- the node addresses of the file ----

/// A second node, at another name and port.
const OTHER_NODE: &str =
    "/dns/node.example.org/tcp/2049/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCvtNk4UufnuMtMkNfbPcwVXr";

/// The same name and port as [`OTHER_NODE`], with another node id.
const OTHER_NODE_NEW_ID: &str =
    "/dns/node.example.org/tcp/2049/p2p/12D3KooWRwiPkkrH7V9ycCazhdbHNfuDiXaEHaSvCDnoKoyPRX6h";

fn known(text: &str) -> KnownNode {
    KnownNode::parse(text).expect("a stored address")
}

#[test]
fn a_node_saved_in_a_folder_with_no_file_is_the_one_address_of_the_file() {
    let profile = profile();

    save_node_addresses(&profile.dir, &known(NODE)).expect("saved");

    assert_eq!(
        load(&profile.dir).expect("loads").node_addresses(),
        [NODE.to_owned()]
    );
}

#[test]
fn a_saved_node_goes_first_and_the_others_are_kept_in_their_order() {
    let profile = profile();
    plant(&profile, &format!("node_addresses = [\"{NODE}\"]\n"));

    save_node_addresses(&profile.dir, &known(OTHER_NODE)).expect("saved");

    assert_eq!(
        load(&profile.dir).expect("loads").node_addresses(),
        [OTHER_NODE.to_owned(), NODE.to_owned()]
    );
}

#[test]
fn a_saved_node_replaces_the_id_listed_at_its_name_and_port() {
    let profile = profile();
    plant(
        &profile,
        &format!("node_addresses = [\"{NODE}\", \"{OTHER_NODE}\"]\n"),
    );

    save_node_addresses(&profile.dir, &known(OTHER_NODE_NEW_ID)).expect("saved");

    assert_eq!(
        load(&profile.dir).expect("loads").node_addresses(),
        [OTHER_NODE_NEW_ID.to_owned(), NODE.to_owned()]
    );
}

#[test]
fn saving_a_node_already_listed_first_changes_nothing_but_keeps_one_copy() {
    let profile = profile();
    plant(&profile, &format!("node_addresses = [\"{NODE}\"]\n"));

    save_node_addresses(&profile.dir, &known(NODE)).expect("saved");

    assert_eq!(
        load(&profile.dir).expect("loads").node_addresses(),
        [NODE.to_owned()]
    );
}

#[test]
fn saving_a_node_keeps_every_other_key_of_the_file() {
    let profile = profile();
    plant(
        &profile,
        &format!(
            "node_addresses = [\"{NODE}\"]\nhistory_page_size = 20\nrecheck_min_minutes = 10\n\
             recheck_max_minutes = 30\nunlock_budget_ms = 1500\nlanguage = \"es\"\n"
        ),
    );

    save_node_addresses(&profile.dir, &known(OTHER_NODE)).expect("saved");

    let after = load(&profile.dir).expect("loads");
    assert_eq!(after.language(), Some(Language::Spanish));
    assert_eq!(after.history_page_size(), 20);
    assert_eq!(after.recheck_minutes(), (10, 30));
    assert_eq!(after.unlock_budget_ms(), 1500);
}

#[test]
fn a_fifth_node_is_refused_and_no_other_node_is_dropped_to_make_room() {
    let profile = profile();
    let listed: Vec<String> = (1..=4)
        .map(|port| {
            format!(
                "/ip4/127.0.0.1/tcp/{port}/p2p/12D3KooWD3eckifWpRn9wQpMG9R9hX3sD158z7EqHWmweQAJU5SA"
            )
        })
        .collect();
    let text = format!("node_addresses = [\"{}\"]\n", listed.join("\", \""));
    plant(&profile, &text);

    let error = save_node_addresses(&profile.dir, &known(OTHER_NODE)).expect_err("refused");

    assert!(matches!(error, SaveError::FullList), "{error:?}");
    assert_eq!(bytes_of(&file_of(&profile)), text.as_bytes());
}

#[test]
fn a_file_that_breaks_a_rule_is_not_rewritten_by_a_saved_node() {
    let profile = profile();
    let broken = "history_page_size = 0\n";
    plant(&profile, broken);

    let error = save_node_addresses(&profile.dir, &known(NODE)).expect_err("refused");

    assert!(
        matches!(error, SaveError::Current(LoadError::Invalid(_))),
        "{error:?}"
    );
    assert_eq!(bytes_of(&file_of(&profile)), broken.as_bytes());
}

#[test]
fn a_node_that_is_removed_leaves_every_other_value_of_the_file_as_it_was() {
    let profile = profile();
    let rest = "history_page_size = 20\nrecheck_min_minutes = 10\nrecheck_max_minutes = 30\n\
                unlock_budget_ms = 1500\nlanguage = \"es\"\n";
    plant(
        &profile,
        &format!("node_addresses = [\"{NODE}\", \"{OTHER_NODE}\"]\n{rest}"),
    );

    remove_node_address(&profile.dir, &known(NODE), &known(OTHER_NODE)).expect("removed");

    let expected = parse(format!("node_addresses = [\"{OTHER_NODE}\"]\n{rest}").as_bytes());
    assert_eq!(load(&profile.dir).ok(), expected.ok());
}

#[test]
fn a_file_with_the_same_name_and_another_id_loses_only_the_row_that_was_pressed() {
    let profile = profile();
    plant(
        &profile,
        &format!("node_addresses = [\"{OTHER_NODE}\", \"{OTHER_NODE_NEW_ID}\", \"{NODE}\"]\n"),
    );

    remove_node_address(&profile.dir, &known(OTHER_NODE_NEW_ID), &known(OTHER_NODE))
        .expect("removed");

    assert_eq!(
        load(&profile.dir).expect("loads").node_addresses(),
        [OTHER_NODE.to_owned(), NODE.to_owned()]
    );
}

#[test]
fn the_last_other_node_gives_its_place_to_the_node_of_the_account() {
    let profile = profile();
    plant(&profile, &format!("node_addresses = [\"{NODE}\"]\n"));

    remove_node_address(&profile.dir, &known(NODE), &known(OTHER_NODE)).expect("removed");

    assert_eq!(
        load(&profile.dir).expect("loads").node_addresses(),
        [OTHER_NODE.to_owned()]
    );
}

#[test]
fn a_node_is_not_removed_from_a_file_that_cannot_be_used() {
    let broken = profile();
    plant(&broken, "history_page_size = 0\n");
    let open = profile();
    let text = format!("node_addresses = [\"{NODE}\", \"{OTHER_NODE}\"]\n");
    files::write(file_of(&open), &text).expect("write");
    files::set_permissions(file_of(&open), Permissions::from_mode(0o644)).expect("chmod");

    for profile in [&broken, &open] {
        let before = bytes_of(&file_of(profile));
        let error = remove_node_address(&profile.dir, &known(NODE), &known(OTHER_NODE))
            .expect_err("refused");
        assert!(matches!(error, SaveError::Current(_)), "{error:?}");
        assert_eq!(bytes_of(&file_of(profile)), before);
    }
}

// ---- two writers of the file ----

#[test]
fn of_two_saves_at_once_none_is_lost() {
    use std::sync::Barrier;

    for round in 0..40 {
        let profile = profile();
        let start = Barrier::new(2);
        let (language, node) = std::thread::scope(|scope| {
            let language = scope.spawn(|| {
                start.wait();
                save_language(&profile.dir, Language::Spanish)
            });
            let node = scope.spawn(|| {
                start.wait();
                save_node_addresses(&profile.dir, &known(NODE))
            });
            (
                language.join().expect("the thread of the language"),
                node.join().expect("the thread of the node"),
            )
        });

        language.expect("the language is saved");
        node.expect("the node is saved");
        let after = load(&profile.dir).expect("loads");
        assert_eq!(
            (after.language(), after.node_addresses()),
            (Some(Language::Spanish), [NODE.to_owned()].as_slice()),
            "round {round}"
        );
    }
}
