// SPDX-License-Identifier: AGPL-3.0-only
//! What the removal of a never-signed profile refuses by the records of the profile and by its
//! device id (ADR 0014 section 2.9.1): a creation writes an exact list of names, and a profile
//! with one more, one less or another device id stays, byte for byte.
//!
//! Real profiles and real files in a temporary directory. The states of the first publication are
//! tested beside the open that reads them (`identity/tests/never_signed_removal.rs`).

use pigeon_store::{key_files::ProfileRemoved, sessions::plant_row_for_a_test};

use super::*;
use crate::{
    error::StoreCause,
    identifiers::DeviceId as SdkDeviceId,
    profile::{StoredRecord, environment::ProfileEnvironment, removal::only_a_creation},
};

/// The five records of a creation, spelled out here so that a change of the product list shows.
const CREATED: [&str; 5] = [
    "account.id.v1",
    "device.id.v1",
    "device.state.v1",
    "profile.format",
    "seed.sealed.v1",
];

fn created(directory: &tempfile::TempDir) -> Profile {
    Profile::open_or_create(&database_path(directory), PASSWORD.as_bytes(), SEED).unwrap()
}

/// The refusal of the removal of `profile`, which must leave every file of `directory` as it is
/// and close the profile.
fn refusal_of(directory: &tempfile::TempDir, profile: Profile, case: &str) -> ProfileError {
    let before = files_of(directory.path());

    let refused = profile
        .remove_never_signed()
        .err()
        .unwrap_or_else(|| panic!("{case}: the profile was removed"));

    assert_eq!(files_of(directory.path()), before, "{case}: a file changed");
    drop(
        pigeon_platform::profile_lock::ProfileLock::acquire(&database_path(directory))
            .unwrap_or_else(|_| panic!("{case}: the refusal kept the profile open")),
    );
    refused
}

/// The refusal of a created profile that also holds a record `name`. The planter takes every
/// name, the ones that are closed to the generic writers of the store too.
fn refusal_with(name: &str) -> ProfileError {
    let directory = tempfile::tempdir().unwrap();
    let profile = created(&directory);
    plant_row_for_a_test(&profile.database, name, &[1]).unwrap();
    refusal_of(&directory, profile, name)
}

/// One name of every kind of record that is not a creation's and that leaves the state at "never
/// signed", so only the list of names refuses it.
const OTHER_RECORDS: [&str; 46] = [
    "admission.token.v1.00",
    "batch.sequence.v1.00ab7f",
    "contact.device_notices.v1.00",
    "contact.profile.v1.00",
    "contact.tombstone.v1.00",
    "contact.v1.00",
    "correspondent.v1.00",
    "grant.v1.00",
    "heard-from.v1.00",
    "history.v1.retention",
    "history.v1.total",
    "kept-nodes.v1.00",
    "linking.fanout.v1.00",
    "linking.overflow.v1",
    "local-name.v1.00",
    "mailbox.own.v1.00",
    "mailbox.registered.v1.00",
    "mailbox.write-key.v1.00",
    "message-request.v1.a.00",
    "message-request.v1.refuse-strangers",
    "network.nodes.v1.00",
    "node.address.v1",
    "outbox.p.v1.00",
    "outbox.q.v1.00",
    "outbox.u.v1.00",
    "own.device_list_notices.v1",
    "own.handle.v1.00",
    "own.observation_anchor.v1",
    "own.observed_set.v1",
    "own.offered_keys.v1",
    "own.profile.v1",
    "own.revocation_unreached.v1",
    "own.rotation_mark.v1",
    "prekeys.clock-ahead.v1",
    "prekeys.custody.v1",
    "prekeys.late-wipe.v1",
    "prekeys.rotation.v1",
    "publication.first_refusal.v1",
    "publication.retired.v1",
    "publication.signed.v1",
    "seen-base-key.v1.00",
    "seen-message.v1.g",
    "session.v1.00",
    "trust.v1.00",
    // A kind that no build knows, and the prefix of the drawn ids without an id.
    "a.kind.of.a.later.build.v1",
    "prekey.used.v1",
];

#[test]
fn one_extra_record_of_each_kind_refuses() {
    for name in OTHER_RECORDS {
        let refused = refusal_with(name);

        assert!(
            matches!(refused, ProfileError::NotOnlyACreation),
            "{name}: {refused:?}"
        );
    }
}

/// The records that say that an account may exist refuse before the list is read.
#[test]
fn one_record_of_a_signed_a_recovered_or_a_linked_profile_refuses() {
    for name in ["recovery.made.v1", "linking.listed.v1"] {
        let directory = tempfile::tempdir().unwrap();
        let profile = created(&directory);
        if name == "linking.listed.v1" {
            profile.plant_listing_seen_at_activation(2);
        } else {
            profile.plant_record(name, &[1]);
        }

        let refused = refusal_of(&directory, profile, name);

        assert!(
            matches!(refused, ProfileError::NotNeverSigned),
            "{name}: {refused:?}"
        );
    }
    let pending = refusal_with("publication.pending.v1");
    assert!(
        matches!(
            pending,
            ProfileError::StoredRecordMalformed(StoredRecord::PendingPublication)
        ),
        "{pending:?}"
    );
    for name in ["own.records.v1", "prekeys.private.v1"] {
        let refused = refusal_with(name);
        assert!(
            matches!(refused, ProfileError::Store(_)),
            "{name}: {refused:?}"
        );
    }
}

/// A row of the drawn ids counts as a creation's only in its one canonical form.
#[test]
fn a_drawn_id_that_is_not_canonical_refuses() {
    for name in [
        "prekey.used.v1.",
        "prekey.used.v1.ABCDEF",
        "prekey.used.v1.000000",
        "prekey.used.v1.00000",
        "prekey.used.v1.0000001",
    ] {
        let refused = refusal_with(name);

        assert!(
            matches!(
                refused,
                ProfileError::Store(StoreCause(StoreError::Prekey(
                    PrekeyError::PrekeyIdsMalformed
                )))
            ),
            "{name}: {refused:?}"
        );
    }
}

#[test]
fn a_profile_that_lacks_a_record_of_a_creation_refuses() {
    for name in [
        "account.id.v1",
        "device.id.v1",
        "device.state.v1",
        "seed.sealed.v1",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let profile = created(&directory);
        profile.forget_record(name);

        let refused = refusal_of(&directory, profile, name);

        assert!(
            matches!(refused, ProfileError::NotOnlyACreation),
            "{name}: {refused:?}"
        );
    }
}

/// The list check alone, for what no profile on disk can show: the store lets nobody remove the
/// format record, and a missing record does not make room for a foreign one.
#[test]
fn the_list_takes_the_five_names_once_and_the_drawn_ids_and_nothing_else() {
    let names = |left: &[&str]| left.iter().map(ToString::to_string).collect::<Vec<_>>();
    let mut drawn = names(&CREATED);
    drawn.push("prekey.used.v1.0000ff".to_owned());

    assert!(only_a_creation(&names(&CREATED), 0));
    assert!(only_a_creation(&drawn, 1));
    assert!(!only_a_creation(&drawn, 0), "one name nobody accounts for");
    assert!(
        !only_a_creation(&names(&CREATED), 1),
        "an id that no row holds"
    );
    for missing in CREATED {
        let mut left = names(&CREATED);
        left.retain(|name| name != missing);
        assert!(!only_a_creation(&left, 0), "{missing} is missing");
        left.push("own.records.v1".to_owned());
        assert!(!only_a_creation(&left, 0), "{missing} is replaced");
    }
}

/// A profile of another device id holds the same names and reads never signed, but its account
/// exists: only the first device creates one.
#[test]
fn a_profile_of_another_device_than_the_first_refuses() {
    for (id, removed) in [(1, true), (2, false)] {
        let directory = tempfile::tempdir().unwrap();
        let profile = Profile::open_or_create_as_device_in(
            &database_path(&directory),
            PASSWORD.as_bytes(),
            SEED,
            SdkDeviceId::new(id).unwrap(),
            &ProfileEnvironment::for_open(),
        )
        .unwrap();
        assert_eq!(profile.record_names(), CREATED, "device {id}");

        if removed {
            assert!(matches!(
                profile.remove_never_signed(),
                Ok(ProfileRemoved::Complete)
            ));
            assert_eq!(files_of(directory.path()), Vec::new());
        } else {
            let refused = refusal_of(&directory, profile, "device 2");
            assert!(
                matches!(refused, ProfileError::NotOnlyACreation),
                "{refused:?}"
            );
        }
    }
}
