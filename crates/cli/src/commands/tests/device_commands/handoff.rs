// SPDX-License-Identifier: AGPL-3.0-only
//! HO1 of holder SL-HOLD-1266: what `answer-change --answer not-mine` prints for
//! the keys the notices of the change name, decided by key equality over the rows
//! of the SDK.

use pigeon_sdk::{DeviceAuthPublicKey, DeviceId};

use super::{fingerprint, id, keys, listed, rows_of};
use crate::commands::revoke_device::hand_off_lines_for;

fn named(device: u8, key: DeviceAuthPublicKey) -> (DeviceId, DeviceAuthPublicKey) {
    (id(device), key)
}

/// An active sibling names the command with its id and its full fingerprint, and
/// the same id held by another key names no command for that id. Kills: an id
/// lookup, a command line for a standby or revoked key, a shortened fingerprint.
#[test]
fn an_active_sibling_gets_the_command_and_a_key_that_lost_its_id_does_not() {
    let [own, small, large] = keys();
    // The notice named `small` under id 2; by now `large` holds id 2.
    let held = listed(&[(1, own), (2, small)])
        .merge(&listed(&[(2, large)]))
        .unwrap();
    let rows = rows_of(&held, &own);

    let active = hand_off_lines_for(&[Some(named(2, large))], &rows);
    let moved = hand_off_lines_for(&[Some(named(2, small))], &rows);

    assert_eq!(
        active,
        [format!(
            "To revoke device 2 (fingerprint {}): pigeon-cli revoke-device --profile <PROFILE> \
             --node <NODE> --device 2; check that fingerprint on its question.",
            fingerprint(&large)
        )]
    );
    assert_eq!(
        moved,
        [format!(
            "Device 2 (fingerprint {}) is on standby: no command revokes it by id now; if the \
             device that holds id 2 is revoked, it takes the id.",
            fingerprint(&small)
        )]
    );
    assert!(
        moved
            .iter()
            .all(|line| !line.contains("pigeon-cli revoke-device"))
    );
}

/// A revoked key says so, an own key that cannot revoke (standby or removed) says
/// that, a notice with no key and a key no row holds point to `devices`, and the
/// same line is printed once. Kills: a command for a revoked key, a missing
/// own-standing line, a duplicate line.
#[test]
fn revoked_keys_a_device_that_cannot_revoke_and_keyless_notices_get_their_lines() {
    let [own, gone, sibling, stranger] = keys();
    let mut held = listed(&[(1, own), (2, gone), (3, sibling)]);
    held.revoke(&gone).unwrap();
    let rows = rows_of(&held, &own);

    let revoked = hand_off_lines_for(&[Some(named(2, gone))], &rows);
    let keyless = hand_off_lines_for(&[None, Some(named(9, stranger)), None], &rows);

    assert_eq!(
        revoked,
        [format!(
            "Device 2 (fingerprint {}) is revoked already.",
            fingerprint(&gone)
        )]
    );
    assert_eq!(
        keyless,
        [
            "pigeon-cli devices lists every device of the account; revoke-device revokes the one you do not know."
        ]
    );

    // This device is removed: no command line, the cannot-revoke line instead.
    let mut removed = held.clone();
    removed.revoke(&own).unwrap();
    let rows = rows_of(&removed, &own);
    assert_eq!(
        hand_off_lines_for(&[Some(named(3, sibling))], &rows),
        [
            "This device cannot revoke another device now: revoke it from an active device of the account."
        ]
    );
}
