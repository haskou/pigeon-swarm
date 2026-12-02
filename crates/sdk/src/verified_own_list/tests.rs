// SPDX-License-Identifier: AGPL-3.0-only
//! The witness is the lower witness: a list that verifies keeps its bytes and version, and bytes
//! the lower verification refuses are refused with its error. The verification itself is tested in
//! `pigeon-core`.

use pigeon_crypto::mothers::{self, Account as MotherAccount};

use super::*;

fn signed_list() -> (Vec<u8>, AccountKeys) {
    let alice = MotherAccount::of(mothers::provisioning_a());
    (
        alice.device_list(1, &DeviceSet::new()),
        alice.keys().clone(),
    )
}

#[test]
fn a_list_that_verifies_keeps_its_bytes_and_its_version() {
    let (bytes, keys) = signed_list();
    let list = VerifiedOwnList::verify(bytes.clone(), &keys).unwrap();
    let lower = CoreVerifiedOwnList::verify(bytes.clone(), &keys).unwrap();
    assert_eq!(list.bytes(), bytes.as_slice());
    assert_eq!(list.version(), lower.version());
    assert_eq!(list.as_core().bytes(), lower.bytes());
    assert_eq!(
        VerifiedOwnList::from_core(lower.clone()).as_core().bytes(),
        lower.bytes()
    );
}

#[test]
fn bytes_the_lower_verification_refuses_are_refused_with_its_error() {
    let (mut bytes, keys) = signed_list();
    for damage in [vec![], {
        bytes.truncate(10);
        bytes
    }] {
        assert_eq!(
            VerifiedOwnList::verify(damage.clone(), &keys).unwrap_err(),
            CoreVerifiedOwnList::verify(damage, &keys).unwrap_err()
        );
    }
}
