// SPDX-License-Identifier: AGPL-3.0-only
//! The re-wrap of a real password-only key file onto T1 and the checks of its token.

use super::support::fixtures::{
    NONE, Profile, listed, name, prepared, t1_locator_bytes, t1_locator_path, t1_locator_payload,
};
use super::support::real_rewrap::{
    MemoryKeychain, TYPED, real_t2_key_file, rewrap_token, with_environment,
};
use super::support::steps::{Step, Steps};
use pigeon_crypto::kdf::RamPolicy;
use pigeon_crypto::local_protection::change_password;
use pigeon_crypto::local_protection::database_key::open_database_key;
use pigeon_crypto::local_protection::factor_modes::{FactorAccess, unlock_with_factor_for_tests};
use pigeon_crypto::password::Password;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_store::error::{KeyFileError, StoreError};
use pigeon_store::key_files::{KeyFile, KindChanged, PlatformFiles};

/// S1: the re-wrap of this profile's key file moves it
/// onto T1: the key file holds the token's wrap and the same database key, the
/// locator names the item, and the T1 wrap opens with the password and the stored
/// value to a root key that still opens the database key.
#[test]
fn a_rewrap_of_this_key_file_moves_it_onto_t1_and_the_database_key_still_opens() {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    let keychain = MemoryKeychain::for_attempt(1);
    let files = profile.files(&PlatformFiles);
    let mut lock = profile.lock();
    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    let token = rewrap_token(&key_file, &keychain, attempt);
    let new_wrap = token.wrap().clone();

    assert_eq!(
        files.change_kind_to_t1(token, &KeyProtectionCharter::mint()),
        Ok(KindChanged::Complete)
    );

    let stored = profile.key_file();
    assert_eq!(stored.factor_kind(), 0x10);
    assert_eq!(stored.root_key.to_bytes(), new_wrap.to_bytes());
    assert_eq!(
        stored.database_key.to_bytes(),
        key_file.database_key.to_bytes()
    );
    assert_eq!(
        t1_locator_payload(&profile.database).as_deref(),
        Some(name(1).bytes())
    );
    assert_eq!(listed(&profile.database), NONE);
    let root_key = with_environment(|environment| {
        unlock_with_factor_for_tests(
            &stored.root_key,
            Some(&Password::for_unlock(TYPED).unwrap()),
            FactorAccess::new(&keychain, &name(1)),
            RamPolicy::Checked,
            environment,
        )
        .unwrap()
        .into_parts(&KeyProtectionCharter::mint())
        .0
    });
    assert!(open_database_key(&root_key, &stored.database_key).is_ok());
}

/// S2: a re-wrap checked against
/// another key file is refused before the stray listing and before any write: a
/// token of profile A given with an attempt of profile B, and a key file of B whose
/// database key is not the one the token checked. The key file, locator-10 (a
/// stale one, which the listing would list) and the list stay byte-equal, and the
/// entry stays listed.
#[test]
fn a_rewrap_checked_against_another_key_file_is_refused_and_writes_nothing() {
    let key_file_of_a = real_t2_key_file();
    let key_file_of_b = real_t2_key_file();
    let mixed = KeyFile {
        root_key: key_file_of_b.root_key.clone(),
        database_key: key_file_of_a.database_key.clone(),
    };
    for (stored, checked) in [(&key_file_of_b, &key_file_of_a), (&mixed, &key_file_of_b)] {
        let profile = Profile::new();
        profile.t2_profile_with(stored);
        pigeon_test_support::files::write(
            t1_locator_path(&profile.database),
            t1_locator_bytes(&name(7)),
        )
        .unwrap();
        let steps = Steps::recording();
        let files = profile.files(&steps);
        let mut lock = profile.lock();
        let attempt = files
            .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
            .unwrap();
        let token = rewrap_token(checked, &MemoryKeychain::for_attempt(1), attempt);
        let before = (
            profile.read(".rootkey"),
            profile.read(".locator-10"),
            profile.read(".t1-attempts"),
        );

        assert_eq!(
            files.change_kind_to_t1(token, &KeyProtectionCharter::mint()),
            Err(StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile))
        );

        assert_eq!(steps.order(), [Step::Record], "no listing, no write");
        assert_eq!(
            (
                profile.read(".rootkey"),
                profile.read(".locator-10"),
                profile.read(".t1-attempts"),
            ),
            before
        );
        assert_eq!(listed(&profile.database), [name(1).bytes()]);
    }
}

/// S3: a key file rewritten after the re-wrap (here a password change
/// of the same root key: the database key is unchanged) is refused, with nothing
/// written: the password was proven against a wrap the file no longer holds.
#[test]
fn a_key_file_rewritten_after_the_rewrap_is_refused() {
    let profile = Profile::new();
    let key_file = real_t2_key_file();
    profile.t2_profile_with(&key_file);
    let changed = {
        with_environment(|environment| {
            change_password(
                &key_file.root_key,
                &Password::for_unlock(TYPED).unwrap(),
                &Password::for_set("a changed store test password").unwrap(),
                environment,
                &KeyProtectionCharter::mint(),
            )
            .unwrap()
        })
    };
    let steps = Steps::recording();
    let files = profile.files(&steps);
    let mut lock = profile.lock();
    files
        .replace_root_key(&mut lock, &changed, &KeyProtectionCharter::mint())
        .unwrap();
    let attempt = files
        .record_attempt(&mut lock, prepared(1), &KeyProtectionCharter::mint())
        .unwrap();
    let token = rewrap_token(&key_file, &MemoryKeychain::for_attempt(1), attempt);
    let before = profile.read(".rootkey");

    assert_eq!(
        files.change_kind_to_t1(token, &KeyProtectionCharter::mint()),
        Err(StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile))
    );

    assert_eq!(steps.order(), [Step::KeyFileWrite, Step::Record]);
    assert_eq!(profile.read(".rootkey"), before);
    assert!(profile.read(".locator-10").is_none());
    assert_eq!(listed(&profile.database), [name(1).bytes()]);
}

/// C13 (store half): the new error says what failed in constant text, with no
/// byte of a wrap or a path.
#[test]
fn the_wrap_of_another_key_file_error_shows_constant_text_and_no_bytes() {
    let error = StoreError::KeyFile(KeyFileError::WrapOfAnotherKeyFile);
    assert_eq!(
        error.to_string(),
        "the T1 re-wrap was checked against another key file"
    );
    assert_eq!(format!("{error:?}"), "KeyFile(WrapOfAnotherKeyFile)");
}
