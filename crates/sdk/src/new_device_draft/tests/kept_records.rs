// SPDX-License-Identifier: AGPL-3.0-only
//! The own records of a linked device (spec section 3.8.10, "Success is
//! activation"; ADR 0025 section 2.8.5): the activation keeps the
//! `IdentityDoc` of the provisioning frame and the exact bytes of the
//! `DeviceList` that listed the device, after it verified them, so the device
//! can send. Real keys and signatures, a real `SQLCipher` file, the production
//! Argon2id.

use crate::profile::environment::ProfileEnvironment;
use pigeon_core::account::seed_account_keys;
use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    error::RecordError,
    identity_records::{RecordSigner, device_list::DeviceSet},
    mothers,
    seed::Seed,
};

use super::{
    activation::{
        DEVICE, LISTED_VERSION, account_of, activate_facts, baseline_lists, database_path, device,
        leaked_identity_doc, leaked_list, listed, names, still_holds_everything,
    },
    drafted, network, seed,
};
use crate::{
    new_device_draft::{ActivationError, activate::LinkedFacts},
    profile::Profile,
};

use crate::test_seed::NEW_DEVICE_PASSWORD as PASSWORD;

/// A seed of an account other than the one the tests link.
fn other_seed() -> Seed {
    mothers::seed_b().expect("a canonical seed")
}

#[test]
fn the_activation_keeps_the_identity_doc_and_the_list_that_listed_the_device_as_its_own_records() {
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let facts = listed(&draft, &seed, device(DEVICE));

    let profile = activate_facts(&draft, &facts, &database_path(&directory)).unwrap();

    let kept = profile
        .published_records(&account_of(&seed))
        .unwrap()
        .expect("a linked device keeps its own records");
    assert_eq!(kept.identity_doc_bytes(), facts.identity_doc_bytes);
    assert_eq!(kept.kept_list().bytes(), facts.activation_list_bytes);
    assert_eq!(kept.device_list().version(), LISTED_VERSION);
    assert!(
        kept.is_settled(),
        "no offered key is unsettled on this device"
    );
    assert_eq!(
        kept.device_list()
            .active_device(device(DEVICE))
            .map(|holder| *holder.key()),
        Some(draft.draft.device_key().to_crypto())
    );
}

#[test]
fn the_own_records_of_a_linked_device_are_read_back_after_a_restart() {
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let facts = listed(&draft, &seed, device(DEVICE));
    drop(activate_facts(&draft, &facts, &database_path(&directory)).unwrap());

    let reopened = Profile::open_existing_in(
        &database_path(&directory),
        PASSWORD.as_bytes(),
        &ProfileEnvironment::for_open(),
    )
    .unwrap();

    let kept = reopened
        .published_records(&account_of(&seed))
        .unwrap()
        .expect("the records are in the profile, not in memory");
    assert_eq!(kept.identity_doc_bytes(), facts.identity_doc_bytes);
    assert_eq!(kept.kept_list().bytes(), facts.activation_list_bytes);
}

/// The refused activation of `facts`: no file is written and the draft is
/// intact, so the same draft can be activated again.
fn assert_refused(
    facts: &LinkedFacts<'_>,
    draft: &super::Drafted,
    directory: &tempfile::TempDir,
) -> ActivationError {
    let Err(refused) = activate_facts(draft, facts, &database_path(directory)) else {
        panic!("the activation is refused");
    };
    assert_eq!(names(directory), Vec::<String>::new());
    assert!(still_holds_everything(draft));
    refused
}

#[test]
fn an_activation_with_own_records_that_do_not_verify_writes_nothing() {
    let other = other_seed();
    let draft = drafted();
    let seed = seed();
    let key = draft.draft.device_key();
    let ours = baseline_lists(&seed, key.as_crypto(), device(DEVICE));
    let theirs = baseline_lists(&other, key.as_crypto(), device(DEVICE));
    let garbage: &[u8] = b"not a signed record";
    let cases = [
        (
            "an IdentityDoc of another account",
            theirs.identity_doc_bytes,
            ours.activation_list_bytes,
        ),
        (
            "an IdentityDoc that is not a record",
            garbage,
            ours.activation_list_bytes,
        ),
        (
            "a DeviceList signed for another account",
            ours.identity_doc_bytes,
            theirs.activation_list_bytes,
        ),
        (
            "a DeviceList that is not a record",
            ours.identity_doc_bytes,
            garbage,
        ),
    ];
    for (name, identity_doc_bytes, activation_list_bytes) in cases {
        let directory = tempfile::tempdir().unwrap();
        let facts = LinkedFacts {
            identity_doc_bytes,
            activation_list_bytes,
            ..listed(&draft, &seed, device(DEVICE))
        };

        let refused = assert_refused(&facts, &draft, &directory);

        assert!(
            matches!(refused, ActivationError::OwnRecordsInvalid(_)),
            "{name}: {refused:?}"
        );
    }
}

/// Spec section 3.13.7: the account is the hash of both identity keys, so an
/// `IdentityDoc` with the classical key of the account and the ML-DSA-87 key of
/// another seed is never the account's own record, whether it names the
/// account of the seed (its keys do not hash to it) or the account of its own
/// two keys (another account with the same classical key).
#[test]
fn an_identity_doc_with_the_classical_key_and_a_foreign_ml_dsa_87_key_is_refused_and_nothing_is_written()
 {
    let draft = drafted();
    let seed = seed();
    let identity = seed.identity().unwrap();
    let foreign_pq = other_seed().identity_pq().unwrap();
    let networks = || vec![network(b"public")];
    let conflict = RecordSigner::conflicting_identity_doc_for_tests(
        &identity,
        &seed_account_keys(&seed).unwrap(),
        &foreign_pq,
        1,
        networks(),
    )
    .unwrap();
    let shared_classical_key = RecordSigner::shared_classical_key_identity_doc_for_tests(
        &identity,
        &foreign_pq,
        1,
        networks(),
    )
    .unwrap();
    for (name, document) in [
        ("under the account of the seed", conflict),
        ("under the account of its own keys", shared_classical_key),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let facts = LinkedFacts {
            identity_doc_bytes: Box::leak(document.into_boxed_slice()),
            ..listed(&draft, &seed, device(DEVICE))
        };

        let refused = assert_refused(&facts, &draft, &directory);

        assert!(
            matches!(
                refused,
                ActivationError::OwnRecordsInvalid(RecordError::WrongAccount)
            ),
            "{name}: {refused:?}"
        );
    }
}

#[test]
fn list_bytes_of_another_version_than_the_listing_are_refused_and_nothing_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let key = draft.draft.device_key();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    // The list lists the key at the id, one version below the listing: only
    // the half "this is the list the activation observes" fails.
    let mut devices = DeviceSet::new();
    devices.add(device(DEVICE), key.to_crypto()).unwrap();
    let (_, below) = leaked_list(&signer, LISTED_VERSION - 1, &devices);
    let facts = LinkedFacts {
        activation_list_bytes: below,
        ..listed(&draft, &seed, device(DEVICE))
    };

    let refused = assert_refused(&facts, &draft, &directory);

    assert!(matches!(refused, ActivationError::NotListed), "{refused:?}");
}

#[test]
fn list_bytes_that_do_not_list_the_key_as_active_at_the_id_are_refused_and_nothing_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let draft = drafted();
    let seed = seed();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    // The list the wait verified and the activation observes is the stranger
    // list itself, at the version of the listing, and the bytes are its bytes:
    // the equality half holds and only the half "the key is the active holder
    // of the id" fails.
    let stranger = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let mut devices = DeviceSet::new();
    devices.add(device(DEVICE), stranger).unwrap();
    let (list, bytes) = leaked_list(&signer, LISTED_VERSION, &devices);
    let facts = LinkedFacts {
        activation_list: list,
        activation_list_bytes: bytes,
        identity_doc_bytes: leaked_identity_doc(&signer),
        ..listed(&draft, &seed, device(DEVICE))
    };

    let refused = assert_refused(&facts, &draft, &directory);

    assert!(matches!(refused, ActivationError::NotListed), "{refused:?}");
}
