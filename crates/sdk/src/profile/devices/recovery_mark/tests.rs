// SPDX-License-Identifier: AGPL-3.0-only
//! The record that says a recovery made the profile, read from a real profile
//! on disk: the absent record, the one value that is the mark, and the damaged
//! records that are refused and never rewritten (ADR 0025 section 2.8.4).

use super::{MARK, RECORD_NAME};
use crate::profile::{ProfileError, StoredRecord, devices::own_observation::tests::Scene};

/// The bytes stored under the name of the mark, or `None` when there are none.
fn stored(scene: &Scene) -> Option<Vec<u8>> {
    scene
        .profile
        .database
        .get(RECORD_NAME)
        .unwrap()
        .map(|bytes| bytes.to_vec())
}

/// Kills: an absent record read as a recovery (`Ok(true)`).
#[test]
fn a_profile_with_no_mark_record_was_not_made_by_a_recovery() {
    let scene = Scene::new();

    assert!(!scene.profile.made_by_recovery().unwrap());
    assert_eq!(stored(&scene), None, "the read writes nothing");
}

/// Kills: the mark value changed, or a mark that reads as `false`.
#[test]
fn the_one_byte_mark_means_a_recovery_made_the_profile() {
    let scene = Scene::new();
    scene.damage(RECORD_NAME, &[1]);

    assert!(scene.profile.made_by_recovery().unwrap());
    assert_eq!(stored(&scene), Some(MARK.to_vec()));
}

/// Kills: a length check dropped (`[]`, `[1, 1]`), a value check dropped
/// (`[2]`), or a refused record that is rewritten with the mark.
#[test]
fn a_damaged_mark_is_refused_typed_and_the_stored_bytes_stay_as_they_were() {
    for damaged in [&[][..], &[2], &[1, 1]] {
        let scene = Scene::new();
        scene.damage(RECORD_NAME, damaged);

        assert!(
            matches!(
                scene.profile.made_by_recovery(),
                Err(ProfileError::StoredRecordMalformed(
                    StoredRecord::RecoveryMark
                ))
            ),
            "the record {damaged:?}"
        );
        assert_eq!(
            stored(&scene).as_deref(),
            Some(damaged),
            "the record {damaged:?} is never rewritten"
        );
    }
}
