// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of the account of a device: what it reports, what it refuses and
//! what it holds. The compile-fail side (no key leaves it, no core account
//! goes in) is in `tests/ui/fail`.

use crate::identifiers::{DeviceId as SdkDeviceId, RegistrationId as SdkRegistrationId};
use pigeon_core::{account::Account, error::CoreError};
use pigeon_crypto::{
    error::SeedError,
    log_forms::{Watched, assert_no_leaks, every_print_of},
    registration_id::RegistrationId,
};

use super::DeviceAccount;
use crate::{
    error::{CoreCause, SdkError},
    profile::Profile,
    test_type_probes::assert_wiped_on_drop,
};

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const PASSWORD: &[u8] = b"device account test password";

#[test]
fn the_device_account_of_a_profile_is_the_account_the_profile_keeps() {
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, SEED).unwrap();

    let handle = profile.device_account().unwrap();

    assert_eq!(&handle.account_id_crypto().unwrap(), profile.account_id());
    assert_eq!(handle.device_id(), profile.device_id());
    assert_eq!(
        handle.registration_id(),
        SdkRegistrationId::from_crypto(profile.signer().registration_id())
    );
}

#[test]
fn a_device_account_from_seed_bytes_names_a_bad_character_by_index_without_echoing_the_input() {
    // 64 bytes, so the length passes and the first byte outside `[0-9a-z]`
    // decides: the marker (upper case) is refused at index 0.
    let marker = "SECRETSEED";
    let tail = "qwertyuiop".repeat(5) + "qwer";
    let input = format!("{marker}{tail}");
    assert_eq!(input.len(), 64);

    let error = DeviceAccount::from_seed_bytes(
        input.as_bytes(),
        SdkRegistrationId::from_crypto(RegistrationId::generate()),
    )
    .err()
    .unwrap();

    assert!(matches!(
        error,
        SdkError::Core(CoreCause(CoreError::InvalidSeed(
            SeedError::InvalidCharacter { index: 0 }
        )))
    ));
    assert_no_leaks(
        &every_print_of(&error),
        &[
            Watched::bytes("the refused seed input", input.as_bytes()),
            Watched::bytes("the marker of the input", marker.as_bytes()),
            Watched::bytes("the tail of the input", tail.as_bytes()),
        ],
    );
}

#[test]
fn a_device_account_from_seed_bytes_is_the_first_device_of_its_account() {
    let registration_id = RegistrationId::generate();

    let handle =
        DeviceAccount::from_seed_bytes(SEED, SdkRegistrationId::from_crypto(registration_id))
            .unwrap();
    let core = Account::from_seed_bytes(SEED, registration_id).unwrap();

    assert_eq!(
        handle.device_id(),
        SdkDeviceId::from_crypto(core.device_id())
    );
    assert_eq!(handle.device_id().get(), 1);
    assert_eq!(
        handle.registration_id(),
        SdkRegistrationId::from_crypto(registration_id)
    );
    assert_eq!(
        handle.account_id_crypto().unwrap(),
        core.account_id().unwrap()
    );
}

#[test]
fn the_device_account_holds_only_a_seed_that_wipes_on_drop() {
    let handle = DeviceAccount::from_seed_bytes(
        SEED,
        SdkRegistrationId::from_crypto(RegistrationId::generate()),
    )
    .unwrap();

    // The exhaustive pattern breaks the build when a field is added: a new
    // field must be looked at here before it can hold a secret of its own.
    let DeviceAccount { account } = handle;

    assert_wiped_on_drop(crate::test_seed::account_seed(&account));
}
