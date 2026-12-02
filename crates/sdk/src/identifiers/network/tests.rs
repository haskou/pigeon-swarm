// SPDX-License-Identifier: AGPL-3.0-only
//! The conversions of the network id: a lower value round-trips and a refused length stays
//! refused with the lower error. The length rule itself is tested in `pigeon-proto`.

use super::*;

#[test]
fn a_network_id_of_the_lower_crate_comes_back_unchanged() {
    for bytes in [vec![1], b"public".to_vec(), vec![7; 255]] {
        let lower = ProtoNetworkId::new(bytes.clone()).unwrap();
        let id = NetworkId::from_proto(lower.clone());
        assert_eq!(id.as_proto(), &lower);
        assert_eq!(id.as_bytes(), bytes.as_slice());
        assert_eq!(NetworkId::new(bytes).unwrap().as_proto(), &lower);
    }
}

#[test]
fn a_length_the_lower_crate_refuses_is_refused_with_its_error() {
    for bytes in [vec![], vec![7; 256]] {
        assert_eq!(
            NetworkId::new(bytes.clone()).unwrap_err(),
            ProtoNetworkId::new(bytes).unwrap_err()
        );
    }
}

#[test]
fn network_ids_are_ordered_byte_wise_and_print_as_the_lower_id() {
    let first = NetworkId::new(b"a".to_vec()).unwrap();
    let second = NetworkId::new(b"b".to_vec()).unwrap();
    assert!(first < second);
    assert_eq!(
        format!("{first:?}"),
        format!("{:?}", ProtoNetworkId::new(b"a".to_vec()).unwrap())
    );
}
