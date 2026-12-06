// SPDX-License-Identifier: AGPL-3.0-only
//! The order of binding a seed to a profile and of writing its device state.

use super::*;

/// The record the device state is kept in (`pigeon_store::device_state`).
const DEVICE_STATE_RECORD: &str = "device.state.v1";

#[test]
fn a_seed_of_another_account_is_refused_before_any_device_state_is_written() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);
    // A profile bound to SEED that holds no device state yet.
    let bound = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    bound.database.delete(DEVICE_STATE_RECORD).unwrap();
    assert!(bound.database.get(DEVICE_STATE_RECORD).unwrap().is_none());

    // `bound` stays open to read the database after the refused open, so the
    // second handle is played as another process (the lock is skipped).
    let error = Profile::sharing_the_file(|| {
        Profile::open_or_create(&path, PASSWORD.as_bytes(), OTHER_SEED)
    })
    .err()
    .unwrap();

    assert!(matches!(error, ProfileError::AccountMismatch));
    assert!(
        bound.database.get(DEVICE_STATE_RECORD).unwrap().is_none(),
        "the refused open drew and stored a device state"
    );
    // The right seed still opens it and draws the state then.
    Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED))
        .unwrap();
    assert!(bound.database.get(DEVICE_STATE_RECORD).unwrap().is_some());
}
