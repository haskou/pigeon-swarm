// SPDX-License-Identifier: AGPL-3.0-only
//! Every kind of the wire has one kind here and comes back unchanged, with the
//! same name.

use super::*;

const KINDS: [ProtoRecordKind; 3] = [
    ProtoRecordKind::IdentityDoc,
    ProtoRecordKind::DeviceList,
    ProtoRecordKind::Profile,
];

#[test]
fn a_kind_of_the_wire_comes_back_unchanged() {
    for lower in KINDS {
        assert_eq!(RecordKind::from_proto(lower).to_proto(), lower);
    }
}

#[test]
fn the_three_kinds_stay_three_distinct_kinds() {
    let kinds = KINDS.map(RecordKind::from_proto);
    assert_ne!(kinds[0], kinds[1]);
    assert_ne!(kinds[1], kinds[2]);
    assert_ne!(kinds[0], kinds[2]);
}

#[test]
fn a_kind_prints_as_the_wire_kind() {
    for lower in KINDS {
        assert_eq!(
            format!("{:?}", RecordKind::from_proto(lower)),
            format!("{lower:?}")
        );
    }
}
