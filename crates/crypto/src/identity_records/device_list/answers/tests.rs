// SPDX-License-Identifier: AGPL-3.0-only
//! What `absorb` reports of the answers of one rotation; the decision built on
//! it is tested with real sessions in `tests/it/r3_decision.rs`.

use super::*;
use crate::device::DeviceId;
use crate::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use crate::identity_records::device_list::DeviceSet;
use crate::mothers::{self, Account};

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .expect("a key")
        .public_key()
        .expect("a public key")
}

/// The device set with the devices `(number, key, revoked)`.
fn set_of(entries: &[(u8, DeviceAuthPublicKey, bool)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (number, key, revoked) in entries {
        set.add(DeviceId::new(*number).expect("an id"), *key)
            .expect("free id");
        if *revoked {
            set.revoke(key).expect("listed");
        }
    }
    set
}

struct Scene {
    account: Account,
}

impl Scene {
    fn new() -> Self {
        Self {
            account: Account::of(mothers::provisioning_a()),
        }
    }

    fn list(&self, version: u64, entries: &[(u8, DeviceAuthPublicKey, bool)]) -> Vec<u8> {
        self.account
            .signer()
            .device_list_for_tests(version, &set_of(entries))
            .expect("a signed list")
    }

    fn absorb(&self, answers: &[&[u8]], held_bytes: &[u8]) -> Absorbed {
        let held = VerifiedDeviceList::verify(held_bytes, self.account.keys(), None).expect("held");
        absorb(answers, self.account.keys(), &held, held_bytes).expect("absorbed")
    }
}

#[test]
fn two_lists_of_one_version_are_a_fork_when_the_second_only_adds_a_tombstone() {
    let scene = Scene::new();
    let (first, second, third) = (key(), key(), key());
    let held = scene.list(1, &[(1, first, false)]);
    let plain = scene.list(2, &[(1, first, false), (2, second, false)]);
    let with_tombstone = scene.list(
        2,
        &[(1, first, false), (2, second, false), (3, third, true)],
    );

    for answers in [[&plain, &with_tombstone], [&with_tombstone, &plain]] {
        let answers: Vec<&[u8]> = answers.iter().map(|bytes| bytes.as_slice()).collect();
        let absorbed = scene.absorb(&answers, &held);
        assert!(absorbed.fork, "two verified lists of version 2 differ");
        assert!(absorbed.newest_answered);
    }
    // The controls: either alone, or the same one twice, is no fork.
    for answers in [
        vec![plain.as_slice()],
        vec![plain.as_slice(), plain.as_slice()],
    ] {
        assert!(!scene.absorb(&answers, &held).fork);
    }
}

#[test]
fn two_lists_of_a_version_below_the_held_one_are_no_fork_and_the_held_list_is_the_newest() {
    let scene = Scene::new();
    let (first, second, third) = (key(), key(), key());
    let older = scene.list(2, &[(1, first, false), (2, second, false)]);
    let other_older = scene.list(2, &[(1, first, false), (3, third, false)]);
    let held = scene.list(4, &[(1, first, false)]);

    let absorbed = scene.absorb(&[&older, &other_older, &held], &held);

    assert!(
        !absorbed.fork,
        "lists below the held version are not compared"
    );
    assert!(absorbed.newest_answered, "the held bytes were served again");
    assert_eq!(absorbed.joined.version(), 4);
}
