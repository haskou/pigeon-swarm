// SPDX-License-Identifier: AGPL-3.0-only
//! The order of the parts of a change.

use super::*;

fn part(kind: OwnChangeKind, seen_unix_s: u64) -> ChangePart {
    ChangePart {
        kind,
        fingerprint: None,
        count: None,
        seen_unix_s,
    }
}

#[test]
fn a_change_shows_its_worst_part_first_and_keeps_the_order_of_one_kind() {
    use OwnChangeKind as Kind;
    // The order of the store, with the removal last.
    let store = vec![
        part(Kind::SiblingRemoved, 1),
        part(Kind::DeviceAdded, 2),
        part(Kind::DeviceAddedAndRemoved, 3),
        part(Kind::DeviceAdded, 4),
        part(Kind::ObservationFull, 5),
        part(Kind::ThisDeviceDisplaced, 6),
        part(Kind::ThisDeviceRemoved, 7),
    ];
    let change = OwnChange::new(OwnChangeId::new(1), store).expect("a change with parts");
    let order: Vec<u64> = change.parts().iter().map(|part| part.seen_unix_s).collect();
    assert_eq!(order, [7, 6, 5, 2, 4, 3, 1]);
    assert_eq!(change.worst(), Some(Kind::ThisDeviceRemoved));
}

#[test]
fn a_change_with_no_part_is_no_change() {
    assert_eq!(OwnChange::new(OwnChangeId::new(1), Vec::new()), None);
}
