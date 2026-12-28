// SPDX-License-Identifier: AGPL-3.0-only
//! The one resolution of an id to a key, over the rows of the SDK, before the
//! question.

use pigeon_sdk::{OwnDeviceState, error::SdkError};

use super::{fingerprint, id, keys, listed, rows_of};
use crate::commands::{CommandError, devices::row_line, revoke_device::resolve::resolve};
use crate::notice_support::lower_key;

/// An id with an active key and a standby key resolves to the active key, and
/// the standby row is listed beside it. Kills: the standby key chosen, a standby
/// row dropped from the question.
#[test]
fn an_id_with_an_active_and_a_standby_key_names_the_active_key_and_lists_the_standby_one() {
    let [small, large, own] = keys();
    let mut first = listed(&[(1, own), (2, small)]);
    let second = listed(&[(2, large)]);
    first = first.merge(&second).unwrap();
    let rows = rows_of(&first, &own);

    let target = resolve(&rows, id(2)).unwrap();

    assert_eq!(target.row.key(), &large);
    assert_eq!(target.row.state(), OwnDeviceState::Active);
    assert!(!target.row.is_this_device());
    let standby: Vec<_> = target.standby.iter().map(|row| *row.key()).collect();
    assert_eq!(standby, [small]);
    assert!(!target.no_other_active, "the large key is active");
}

/// An id that no row holds and a revoked id are refused before any question (the
/// id the observed set shows revoked is `tests/notices/device_commands/listing`,
/// over a real profile). Kills: a resolver that asks about an id with no active
/// key.
#[test]
fn an_absent_and_a_revoked_id_name_no_key() {
    let [first, second, third] = keys();
    let mut held = listed(&[(1, first), (2, second), (3, third)]);
    held.revoke(&lower_key(&second)).unwrap();
    let rows = rows_of(&held, &first);

    for device in [2, 9] {
        let error = resolve(&rows, id(device)).err().unwrap();
        assert!(
            matches!(error, CommandError::NoActiveDevice { device: named } if named == device),
            "{error}"
        );
    }
}

/// The own id names the own key, and the mark is on that row alone. Kills: a
/// mark by id, a `==` turned into `!=`, a target that is not the key of the row.
#[test]
fn the_own_id_names_the_own_key_and_only_that_row_is_marked() {
    let [first, second] = keys();
    let rows = rows_of(&listed(&[(1, first), (2, second)]), &second);

    let target = resolve(&rows, id(2)).unwrap();

    assert_eq!(target.row.key(), &second);
    assert!(target.row.is_this_device());
    assert_eq!(rows.iter().filter(|row| row.is_this_device()).count(), 1);
    assert!(!target.no_other_active, "the first device is active");
}

/// A device with no other active key says so (SR1 reads it).
#[test]
fn the_only_active_device_is_the_last_one() {
    let [only] = keys();
    let rows = rows_of(&listed(&[(1, only)]), &only);

    assert!(resolve(&rows, id(1)).unwrap().no_other_active);
}

/// A standby device (a larger key holds its id) revokes its own key by its own
/// id and nothing else: another id is the typed standing error of the SDK, before
/// the question. Kills: a standby device that reaches the question for another
/// device, one that cannot revoke its own key, the own key named by the key that
/// holds the id.
#[test]
fn a_standby_device_names_only_its_own_key_by_its_own_id() {
    let [own, large, sibling] = keys();
    // `own` and `large` share id 1 (`large` holds it); `sibling` holds id 2.
    let mut held = listed(&[(1, own), (2, sibling)]);
    held = held.merge(&listed(&[(1, large)])).unwrap();
    let rows = rows_of(&held, &own);
    let own_row = rows.iter().find(|row| row.is_this_device()).unwrap();
    assert_eq!(own_row.state(), OwnDeviceState::Standby, "premise");

    let other = resolve(&rows, id(2)).err().unwrap();
    assert!(
        matches!(other, CommandError::Sdk(SdkError::OwnKeyStandby)),
        "{other}"
    );
    let named = resolve(&rows, id(1)).unwrap();
    assert_eq!(
        named.row.key(),
        &own,
        "the own key, not the key that holds id 1"
    );
    assert_eq!(named.standby.len(), 0);
}

/// A removed device (its own key revoked) names nothing: every id is the typed
/// error before the question. Kills: a removed device that reaches the question.
#[test]
fn a_removed_device_names_nothing() {
    let [own, sibling] = keys();
    let mut held = listed(&[(1, own), (2, sibling)]);
    held.revoke(&lower_key(&own)).unwrap();
    let rows = rows_of(&held, &own);

    for device in [1, 2] {
        let error = resolve(&rows, id(device)).err().unwrap();
        assert!(
            matches!(error, CommandError::Sdk(SdkError::OwnDeviceRemoved)),
            "id {device}: {error}"
        );
    }
}

/// The text of a row is the one fingerprint of its key, 19 characters, never a
/// prefix. Kills: a shortened fingerprint, a second form of the key.
#[test]
fn the_row_shows_the_full_fingerprint_of_its_key() {
    let [own, sibling] = keys();
    let rows = rows_of(&listed(&[(1, own), (2, sibling)]), &own);
    let target = resolve(&rows, id(2)).unwrap();

    let line = row_line(target.row);

    assert_eq!(
        line,
        format!("device 2  fingerprint {}  active", fingerprint(&sibling))
    );
    assert_eq!(fingerprint(&sibling).len(), 19);
}

/// A standby device that names the id it shares with the active key of another
/// device resolves to its own key; the active key under that id is never the
/// target, and the pre-check refuses a front end that names that key. Kills: a
/// target that is the key holding the id, a pre-check by id.
#[test]
fn a_standby_device_never_targets_the_active_key_under_its_own_id() {
    let [own, large] = keys();
    let held = listed(&[(1, own)]).merge(&listed(&[(1, large)])).unwrap();
    let rows = rows_of(&held, &own);

    assert_eq!(resolve(&rows, id(1)).unwrap().row.key(), &own);
    assert_eq!(
        pigeon_sdk::refuse_signing_unless_allowed(&rows, Some(&large)),
        Err(SdkError::OwnKeyStandby)
    );
}
