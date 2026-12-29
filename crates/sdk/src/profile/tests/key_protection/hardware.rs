// SPDX-License-Identifier: AGPL-3.0-only
//! A profile on a device with a security chip, through the product entries: a new
//! account and a recovered one, their next open, the password change, the
//! confirmation and the removal.

use pigeon_key_protection::test_support::chip::{ChipCall, ChipScript, SoftwareChip};

use super::*;
use crate::{
    new_device_draft::ProfileEnvironment,
    profile::{ProtectionOffer, TierOffer, test_environment::with_security_chip},
};

const T0_KIND: u8 = 0x05;
const CHANGED: &[u8] = b"another good password of the hardware tests";

/// The open of the profile at `path` on this device.
fn open(path: &Path, password: &[u8]) -> Result<Profile, ProfileError> {
    Profile::open_existing_in(path, password, &ProfileEnvironment::for_open())
}

/// What a first run is offered is what it gets, and the credential store, which
/// would answer, is asked nothing.
#[test]
fn a_new_account_gets_the_hardware_level_that_was_offered() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let chip = SoftwareChip::new(ChipScript::present());
    let store = CountingKeyStore::new(Script::present());

    with_security_chip(&chip, || {
        let offer: ProtectionOffer = with_key_store(&store, || {
            Profile::protection_offer_in(&ProfileEnvironment::for_open())
        })
        .unwrap();
        assert_eq!(
            offer.tiers(),
            TierOffer::Selected(ProtectionLevel::Hardware)
        );

        let made = create_on(&store, &path).unwrap();
        assert_eq!(made.protection().level(), ProtectionLevel::Hardware);
        drop(made);
        assert_eq!(kind_on_disk(&path), T0_KIND);
        assert!(!sibling(&path, T1_LOCATOR).exists());
        assert_eq!(listed(&path), None);

        let opened = open(&path, PASSWORD.as_bytes()).unwrap();
        assert_eq!(opened.protection().level(), ProtectionLevel::Hardware);
    });
    assert_eq!(store.calls(), Vec::new());
}

#[test]
fn a_recovered_account_gets_the_hardware_level() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let chip = SoftwareChip::new(ChipScript::present());
    let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();

    let recovered = with_security_chip(&chip, || {
        Profile::create_with_seed_as_device(
            &path,
            PASSWORD.as_bytes(),
            &seed,
            DeviceId::new(2).unwrap(),
            &ProfileEnvironment::for_open(),
        )
    })
    .unwrap();

    assert_eq!(recovered.protection().level(), ProtectionLevel::Hardware);
    assert_eq!(kind_on_disk(&path), T0_KIND);
}

/// The open profile keeps the chip of its environment for the confirmation, the
/// password change and its removal.
#[test]
fn an_open_account_confirms_changes_its_password_and_is_removed() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let chip = SoftwareChip::new(ChipScript::present());
    with_security_chip(&chip, || {
        let profile = account_on_this_device(&path);
        assert!(profile.authorize(PASSWORD.as_bytes()).is_ok());
        assert!(profile.authorize(CHANGED).is_err());
        assert!(
            profile
                .change_password(PASSWORD.as_bytes(), CHANGED)
                .is_ok()
        );
        drop(profile);

        assert!(open(&path, PASSWORD.as_bytes()).is_err());
        let profile = open(&path, CHANGED).unwrap();
        let asked = chip.calls().len();
        let store = profile.key_store();
        let removed = profile.remove_files(&PlatformFiles, &store);
        assert!(matches!(removed, Ok(ProfileRemoved::Complete)));
        assert_eq!(chip.calls().len(), asked, "a removal asks no chip");
    });
    assert_eq!(
        chip.calls()
            .iter()
            .filter(|call| **call == ChipCall::NewKey)
            .count(),
        1,
        "one key for the life of the account"
    );
    assert!(!sibling(&path, ".locator-05").exists());
    assert!(!sibling(&path, KEY_FILE).exists());
}

/// A new account at the level the device gives.
fn account_on_this_device(path: &Path) -> Profile {
    let store = CountingKeyStore::new(Script::answering(Availability::Absent));
    create_on(&store, path).unwrap()
}

/// The answer after an end inside the chip is the class of a store that is away:
/// the screen offers the retry and the restore from the seed.
#[test]
fn an_unlock_after_an_end_inside_the_chip_is_temporary_and_the_next_one_opens() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    let chip = SoftwareChip::new(ChipScript::present());
    with_security_chip(&chip, || {
        drop(account_on_this_device(&path));
        pigeon_test_support::files::write(sibling(&path, ".chip-asked"), b"").unwrap();
        let asked = chip.calls().len();

        let refused = open(&path, PASSWORD.as_bytes()).err().expect("refused");
        assert_eq!(refused.key_store_class(), Some(KeyStoreClass::Temporary));
        assert_eq!(
            refused.unlock_refusal(),
            Some(crate::profile::UnlockRefusal::Temporary)
        );
        assert_eq!(chip.calls().len(), asked, "the chip is not asked");

        assert!(open(&path, PASSWORD.as_bytes()).is_ok());
    });
}
