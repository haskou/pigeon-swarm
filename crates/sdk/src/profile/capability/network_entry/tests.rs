// SPDX-License-Identifier: AGPL-3.0-only
//! A private network is entered with a signer of this device or not at all, and a removed device
//! gets none.

use super::*;
use crate::profile::own_observation::tests::Scene;

fn private() -> ProtoNetworkId {
    ProtoNetworkId::new(b"n1".to_vec()).unwrap()
}

#[test]
fn an_entry_to_a_private_network_names_it_and_brings_the_signer_of_this_device_for_it() {
    let scene = Scene::new();

    let entry = scene.profile.entry_to(&private()).unwrap();

    assert_eq!(entry.network(), NetworkId::from_proto(private()));
    let signer = entry.into_signer().expect("a signer");
    assert_eq!(*signer.network(), private());
    assert_eq!(signer.account_id(), scene.profile.account_id());
}

#[test]
fn an_entry_to_the_public_network_names_it_and_brings_no_signer() {
    let scene = Scene::new();
    let public = ProtoNetworkId::public();

    for entry in [
        NetworkEntry::public(),
        scene.profile.entry_to(&public).unwrap(),
    ] {
        assert!(entry.network().is_public());
        assert!(entry.into_signer().is_none());
    }
}

#[test]
fn a_removed_device_gets_no_entry_to_a_private_network() {
    let scene = Scene::new();
    scene.remove_this_device();
    assert!(scene.profile.refuse_sending_when_removed().is_err());

    let refused = scene.profile.entry_to(&private());

    assert!(matches!(refused, Err(SdkError::OwnDeviceRemoved)));
    assert!(scene.profile.entry_to(&ProtoNetworkId::public()).is_ok());
}
