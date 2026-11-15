// SPDX-License-Identifier: AGPL-3.0-only
//! `recover`, `recover --finish`, `recover --give-up` and `recover --resume` against a real
//! `pigeon-node`, with real seeds, records, signatures and profiles (Argon2id at
//! its production cost). The giving up of a leftover and of a stuck profile is in
//! `settle_exits`, `send` in `send_to_a_card` and the warning of `create-identity`
//! about rejected prekeys in `prekey_warning`. The fixture is `tests/notice_support`; the module is in
//! the nested-cargo group of `.config/nextest.toml` because it starts the node
//! binary with a nested cargo, like the `deliver` tests of the parent module.

use pigeon_sdk::{DeviceAccount, Profile, RegistrationId};

use super::super::{CommandError, finish, give_up, recover, resume};
use crate::{
    args::{ProfileArgs, RecoverArgs, RecoverMode},
    hex,
    notice_support::{OneDevice, PASSWORD, account_with_one_device},
};
use pigeon_sdk::{RecoveryError, error::SdkError};
use zeroize::Zeroizing;

/// The fixture starts the node binary with a nested cargo (`notice_support`,
/// through a `#[path]` module that `tools/dev/nextest-groups-check.py` does not
/// follow), so this module names the tool itself and lands in the group
/// `nested-cargo`, like `commands::tests`.
#[expect(dead_code, reason = "a marker for the group check, read by no code")]
const FIXTURE_NESTED_TOOL: &str = "cargo";

/// The password of the profiles these tests make. Distinct from the fixture's
/// own, so a test that uses the wrong one is plain to see.
const NEW_PASSWORD: &[u8] = b"PS692 recovered device password";

fn args(account: &OneDevice, profile: std::path::PathBuf, mode: RecoverMode) -> RecoverArgs {
    RecoverArgs {
        profile: ProfileArgs {
            profile,
            password_file: None,
        },
        node: account.address.clone(),
        one_time_prekeys: 2,
        mode,
        accept_data_loss: false,
        first_run: pigeon_sdk::profile::FirstRunChoice::FollowSelection,
    }
}

fn seed_bytes(account: &OneDevice) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(account.seed.clone().into_bytes())
}

/// The seed of `account` as `create-identity` showed it: with its check letters.
fn checked_seed_bytes(account: &OneDevice) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(account.checked_seed.clone().into_bytes())
}

/// The seed of `account` with its last character swapped for another character
/// of the seed: still a well-formed seed, of another account.
fn seed_with_a_typo(account: &OneDevice) -> Zeroizing<Vec<u8>> {
    let mut seed = account.seed.clone().into_bytes();
    let last = seed.len() - 1;
    let other = *seed.iter().find(|byte| **byte != seed[last]).unwrap();
    seed[last] = other;
    Zeroizing::new(seed)
}

/// The account id of the fixture's seed, as the CLI prints it.
fn account_id_text(account: &OneDevice) -> String {
    let account =
        DeviceAccount::from_seed_bytes(account.seed.as_bytes(), RegistrationId::generate())
            .unwrap();
    hex::encode(account.account_id().unwrap().as_bytes())
}

fn run<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn files_in(directory: &tempfile::TempDir) -> Vec<String> {
    std::fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn a_seed_with_a_typo_finds_no_account_shows_nothing_and_makes_no_profile() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let recovering = args(
        &account,
        directory.path().join("phone.db"),
        RecoverMode::Recover,
    );
    let mut notes = Vec::new();

    let error = run(recover(
        &recovering,
        NEW_PASSWORD,
        seed_with_a_typo(&account),
        &mut notes,
    ))
    .unwrap_err();

    assert!(
        matches!(error, CommandError::Recovery(RecoveryError::NoIdentity)),
        "{error}"
    );
    assert!(notes.is_empty(), "no account was found, so none is shown");
    assert!(files_in(&directory).is_empty(), "no profile was made");
}

#[test]
fn the_account_is_shown_before_the_profile_is_made_even_when_making_it_fails() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    // A profile in a folder that does not exist cannot be made, after the
    // account was found.
    let unmakeable = directory.path().join("no-such-folder").join("phone.db");
    let recovering = args(&account, unmakeable, RecoverMode::Recover);
    let mut notes = Vec::new();

    let error = run(recover(
        &recovering,
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap_err();

    let shown = String::from_utf8(notes).unwrap();
    assert!(shown.contains(&account_id_text(&account)), "{shown}");
    assert!(
        matches!(error, CommandError::Recovery(RecoveryError::Profile(_))),
        "{error}"
    );
    assert!(files_in(&directory).is_empty(), "no profile was made");
}

#[test]
fn a_recovery_shows_the_account_and_makes_a_profile_that_opens_with_the_password() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    let recovering = args(&account, profile.clone(), RecoverMode::Recover);
    let mut notes = Vec::new();

    // The seed as it was written down at creation, with its check letters.
    run(recover(
        &recovering,
        NEW_PASSWORD,
        checked_seed_bytes(&account),
        &mut notes,
    ))
    .unwrap();

    let shown = String::from_utf8(notes).unwrap();
    assert!(shown.contains(&account_id_text(&account)), "{shown}");
    assert!(!shown.contains(&account.seed), "the seed is never shown");
    assert!(!shown.contains(&account.checked_seed), "{shown}");
    Profile::open(&profile, NEW_PASSWORD).unwrap();
}

#[test]
fn finishing_and_giving_up_a_profile_that_is_confirmed_are_refused_and_keep_it() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    run(recover(
        &args(&account, profile.clone(), RecoverMode::Recover),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap();

    let finishing = run(finish(
        &args(&account, profile.clone(), RecoverMode::Finish),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap_err();
    let giving_up = run(give_up(
        &args(&account, profile.clone(), RecoverMode::GiveUp),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap_err();

    for error in [finishing, giving_up] {
        assert!(matches!(error, CommandError::ListingConfirmed), "{error}");
    }
    Profile::open(&profile, NEW_PASSWORD).unwrap();
}

/// One more one-time prekey than a batch holds (the limit of `--one-time-prekeys`):
/// the SDK builds the batch after the list is taken and before the bundle is
/// sent, so a recovery asked for this many stops there. The node holds the list;
/// the profile is kept with the listing confirmed and no key published.
const MORE_PREKEYS_THAN_A_BATCH_HOLDS: usize = 101;

/// Runs a recovery on `profile` that stops at the bundle step (see
/// [`MORE_PREKEYS_THAN_A_BATCH_HOLDS`]) and returns the error `recover` gave.
fn recovery_that_stopped_at_the_bundle_step(
    account: &OneDevice,
    profile: &std::path::Path,
) -> CommandError {
    let mut recovering = args(account, profile.to_path_buf(), RecoverMode::Recover);
    recovering.one_time_prekeys = MORE_PREKEYS_THAN_A_BATCH_HOLDS;
    run(recover(
        &recovering,
        NEW_PASSWORD,
        seed_bytes(account),
        &mut Vec::new(),
    ))
    .unwrap_err()
}

#[test]
fn recover_resume_ends_a_recovery_whose_bundle_step_stopped() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    let stopped = recovery_that_stopped_at_the_bundle_step(&account, &profile);
    assert!(
        matches!(stopped, CommandError::UnconfirmedProfile { .. }),
        "{stopped}"
    );
    let mut notes = Vec::new();

    run(resume(
        &args(&account, profile.clone(), RecoverMode::Resume),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut notes,
    ))
    .unwrap();

    let shown = String::from_utf8(notes).unwrap();
    assert!(shown.contains(&account_id_text(&account)), "{shown}");
    assert!(shown.contains("no device list is signed"), "{shown}");
    assert!(!shown.contains(&account.seed), "the seed is never shown");
    Profile::open(&profile, NEW_PASSWORD).unwrap();
}

#[test]
fn recover_resume_on_a_finished_profile_sends_nothing() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    run(recover(
        &args(&account, profile.clone(), RecoverMode::Recover),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap();

    let error = run(resume(
        &args(&account, profile.clone(), RecoverMode::Resume),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap_err();

    // The keys are held and no publication is pending: the profile published
    // already, and the refusal comes before any request (SDK tests prove the
    // count; here the typed refusal and the profile that still opens).
    assert!(
        matches!(
            error,
            CommandError::Recovery(RecoveryError::Sdk(SdkError::Store(_)))
        ),
        "{error}"
    );
    Profile::open(&profile, NEW_PASSWORD).unwrap();
}

#[test]
fn the_confirmed_listing_refusal_and_the_kept_profile_message_name_recover_resume() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");

    let stopped = recovery_that_stopped_at_the_bundle_step(&account, &profile);
    let refused = run(finish(
        &args(&account, profile.clone(), RecoverMode::Finish),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap_err();

    for error in [stopped, refused] {
        let text = error.to_string();
        assert!(text.contains("`recover --resume`"), "{text}");
    }
}

#[test]
fn a_wrong_password_signs_nothing_for_finish_or_give_up() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let account = account_with_one_device();
    let directory = tempfile::tempdir().unwrap();
    let profile = directory.path().join("phone.db");
    run(recover(
        &args(&account, profile.clone(), RecoverMode::Recover),
        NEW_PASSWORD,
        seed_bytes(&account),
        &mut Vec::new(),
    ))
    .unwrap();

    for settle in [RecoverMode::Finish, RecoverMode::GiveUp] {
        let recovering = args(&account, profile.clone(), settle);
        let error = match settle {
            RecoverMode::Finish => run(finish(
                &recovering,
                PASSWORD.as_bytes(),
                seed_bytes(&account),
                &mut Vec::new(),
            )),
            _ => run(give_up(
                &recovering,
                PASSWORD.as_bytes(),
                seed_bytes(&account),
                &mut Vec::new(),
            )),
        }
        .unwrap_err();

        assert!(
            matches!(error, CommandError::Recovery(RecoveryError::Profile(_))),
            "{error}"
        );
    }
    Profile::open(&profile, NEW_PASSWORD).unwrap();
}

mod prekey_warning;
mod send_to_a_card;
mod settle_exits;
