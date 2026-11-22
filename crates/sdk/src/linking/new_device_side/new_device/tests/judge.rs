// SPDX-License-Identifier: AGPL-3.0-only
//! What a served `DeviceList` means for the waiting device (ADR 0025 section
//! 2.8.5): the verdicts, with real signed lists. A node can end the wait by
//! saying nothing the account did not sign.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::device_list::{DeviceSet, DeviceStatus},
};

use pigeon_core::held_record::{Verdict, judge};

use crate::{
    linking::test_support::{Existing, manual_clock},
    peer::HeldDeviceList,
};

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .expect("device key")
        .public_key()
        .expect("public key")
}

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).expect("device id")
}

/// The existing device's own key under its own id plus `others`.
fn list_with(
    existing: &Existing,
    version: u64,
    others: &[(DeviceId, DeviceAuthPublicKey, bool)],
) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    devices
        .add(
            existing.account.device_id(),
            existing.device_key.public_key().expect("public key"),
        )
        .expect("added");
    for (device_id, key, revoked) in others {
        devices.add(*device_id, *key).expect("added");
        if *revoked {
            devices.revoke(key).expect("revoked");
        }
    }
    existing.signed_list(version, &devices)
}

fn judged(existing: &Existing, served: &[u8], key: &DeviceAuthPublicKey) -> Verdict {
    judge(
        served,
        existing.doc.keys(),
        HeldDeviceList::new(&existing.verified_list, &existing.device_list),
        existing.verified_list.version(),
        key,
    )
}

#[test]
fn a_newer_list_that_lists_the_key_as_active_links_the_device() {
    let existing = Existing::new(manual_clock().as_ref());
    let key = new_key();
    let served = list_with(&existing, 2, &[(id(2), key, false)]);
    let Verdict::Linked { device_id, list } = judged(&existing, &served, &key) else {
        panic!("expected Linked");
    };
    assert_eq!(device_id, id(2));
    assert_eq!(
        list.devices().status(&key),
        Some(DeviceStatus::Active(id(2)))
    );
}

#[test]
fn a_newer_list_that_lists_the_key_as_revoked_ends_the_wait() {
    let existing = Existing::new(manual_clock().as_ref());
    let key = new_key();
    let served = list_with(&existing, 2, &[(id(2), key, true)]);
    assert!(matches!(judged(&existing, &served, &key), Verdict::Revoked));
}

#[test]
fn a_newer_list_that_does_not_list_the_key_only_replaces_the_held_one() {
    let existing = Existing::new(manual_clock().as_ref());
    let key = new_key();
    let served = list_with(&existing, 2, &[(id(3), new_key(), false)]);
    let Verdict::Newer(list) = judged(&existing, &served, &key) else {
        panic!("expected Newer");
    };
    assert_eq!(list.version(), 2);
}

#[test]
fn a_newer_list_that_puts_the_key_on_standby_does_not_link_it() {
    let existing = Existing::new(manual_clock().as_ref());
    let (served, standby) = existing.device_list_with_a_standby_key(2);
    assert!(matches!(
        judged(&existing, &served, &standby),
        Verdict::Newer(_)
    ));
}

#[test]
fn bytes_that_are_no_list_are_no_news() {
    let existing = Existing::new(manual_clock().as_ref());
    assert!(matches!(
        judged(&existing, b"not a device list", &new_key()),
        Verdict::NoNews
    ));
    assert!(matches!(
        judged(&existing, &[], &new_key()),
        Verdict::NoNews
    ));
}

#[test]
fn a_list_signed_by_another_account_is_no_news_even_when_it_lists_the_key() {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let stranger = Existing::with_seed(
        b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98",
        clock.as_ref(),
    );
    let key = new_key();
    let served = list_with(&stranger, 2, &[(id(2), key, false)]);
    assert!(matches!(judged(&existing, &served, &key), Verdict::NoNews));
}

#[test]
fn an_older_list_is_no_news_even_when_it_lists_the_key_as_revoked() {
    let existing = Existing::new(manual_clock().as_ref());
    let key = new_key();
    let newer = list_with(&existing, 5, &[(id(3), new_key(), false)]);
    let held_list = pigeon_crypto::identity_records::device_list::VerifiedDeviceList::verify(
        &newer,
        existing.doc.keys(),
        None,
    )
    .expect("verified");
    let older = list_with(&existing, 3, &[(id(2), key, true)]);
    let verdict = judge(
        &older,
        existing.doc.keys(),
        HeldDeviceList::new(&held_list, &newer),
        held_list.version(),
        &key,
    );
    assert!(matches!(verdict, Verdict::NoNews));
}

#[test]
fn the_held_list_served_again_is_no_news() {
    let existing = Existing::new(manual_clock().as_ref());
    assert!(matches!(
        judged(&existing, &existing.device_list, &new_key()),
        Verdict::NoNews
    ));
}

#[test]
fn another_list_signed_for_the_held_version_is_no_news() {
    let existing = Existing::new(manual_clock().as_ref());
    let key = new_key();
    let same_version = list_with(
        &existing,
        existing.verified_list.version(),
        &[(id(2), key, false)],
    );
    assert!(matches!(
        judged(&existing, &same_version, &key),
        Verdict::NoNews
    ));
}
