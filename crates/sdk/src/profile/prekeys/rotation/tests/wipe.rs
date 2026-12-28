// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe that a read to the end allows, below its daily check, and the note of the late rule:
//! the note goes with a wipe and stays when nothing is due.

use super::{
    Device, GRACE, ROTATED,
    planted::{late_note, plant_late_note, plant_retired_pair, retired_pair},
};

#[test]
fn the_note_of_the_late_rule_goes_only_when_a_key_is_wiped() {
    let device = Device::published();
    device.at(ROTATED);
    let pair = plant_retired_pair(&device.profile);
    let note = [1, 0, 0, 0, 0, 0, 0, 0, 1];
    plant_late_note(&device.profile, &note);
    let due = (ROTATED + GRACE) * 1000;

    device.profile.wipe_due_at(due - 1);
    assert_eq!(late_note(&device.profile).as_deref(), Some(&note[..]));
    assert_eq!(retired_pair(&device.profile), Some(pair), "not due");

    device.profile.wipe_due_at(due);
    assert_eq!(late_note(&device.profile), None);
    assert_eq!(retired_pair(&device.profile), None, "due");
}
