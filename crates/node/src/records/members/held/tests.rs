// SPDX-License-Identifier: AGPL-3.0-only
//! The bound of the table, and what goes out when the extra places are taken.

use super::*;

const SMALL: MemberLimits = MemberLimits {
    accounts: 4,
    kept_devices: 8,
    extra_devices: 2,
};

impl Held {
    /// The ids of the devices of `account_id` with their keys.
    pub(in crate::records::members) fn devices_of(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
    ) -> Vec<(u8, [u8; DEVICE_AUTH_PUBLIC_KEY_BYTES])> {
        let devices = self.accounts.get(account_id).map_or(&[][..], |held| held);
        devices.iter().map(|held| (held.id, held.key)).collect()
    }
}

fn account(number: u32) -> [u8; ACCOUNT_ID_BYTES] {
    let mut id = [0; ACCOUNT_ID_BYTES];
    id[..4].copy_from_slice(&number.to_be_bytes());
    id
}

fn device(id: u8) -> Device {
    Device {
        id,
        key: [id; DEVICE_AUTH_PUBLIC_KEY_BYTES],
    }
}

fn devices(count: u8) -> Vec<Device> {
    (1..=count).map(device).collect()
}

fn ids(held: &Held, number: u32) -> Vec<u8> {
    let devices = held.devices_of(&account(number));
    devices.iter().map(|(id, _)| *id).collect()
}

fn passes(held: &Held, number: u32, device: Device) -> bool {
    held.pass(&Claim {
        account_id: &account(number),
        device,
    })
}

/// The bytes of one table of `limits` at the most, with the 16 bytes that the allocator
/// adds to each list of devices and its steps of 16 (ADR 0039 section 2.4).
const fn most_bytes(limits: MemberLimits) -> usize {
    let buckets = (limits.accounts * 8 / 7).next_power_of_two();
    let slot = size_of::<([u8; ACCOUNT_ID_BYTES], Box<[Device]>)>();
    let map = buckets * (slot + 1) + 16;
    let kept = (limits.kept_devices * size_of::<Device>()).next_multiple_of(16) + 16;
    let extra = size_of::<Device>() + 2;
    map + limits.accounts * kept + limits.extra_devices * extra
}

#[test]
fn a_full_table_of_a_node_takes_at_most_the_bytes_of_the_design() {
    assert_eq!(size_of::<Device>(), 34);
    assert_eq!(size_of::<([u8; ACCOUNT_ID_BYTES], Box<[Device]>)>(), 48);
    assert!(most_bytes(MemberLimits::NODE) <= 12_222_480);
    let (accounts, extra) = (
        MemberLimits::NODE.accounts,
        MemberLimits::NODE.extra_devices,
    );
    for grown in [
        MemberLimits {
            accounts: accounts * 2,
            ..MemberLimits::NODE
        },
        MemberLimits {
            kept_devices: 16,
            ..MemberLimits::NODE
        },
        MemberLimits {
            extra_devices: extra * 2,
            ..MemberLimits::NODE
        },
    ] {
        assert!(most_bytes(grown) > 12_222_480, "{grown:?}");
    }
}

#[test]
fn the_room_of_all_accounts_is_reserved_once_and_never_grows() {
    let most = u32::try_from(MemberLimits::NODE.accounts).unwrap();
    let mut held = Held::new(MemberLimits::NODE);
    assert_eq!(held.accounts.capacity(), MemberLimits::NODE.accounts);
    for number in 0..most {
        assert_eq!(held.put(&account(number), &devices(1)), 0);
    }
    assert_eq!(held.accounts.capacity(), MemberLimits::NODE.accounts);
}

#[test]
fn accounts_that_come_and_go_at_the_count_do_not_grow_the_table() {
    // What 32 buckets hold.
    let mut held = Held::new(MemberLimits {
        accounts: 28,
        ..SMALL
    });
    for number in 0..28 {
        held.put(&account(number), &devices(1));
    }
    // Each account that leaves can leave a mark in its bucket.
    for number in 0..5_000 {
        held.put(&account(number), &[]);
        assert_eq!(held.put(&account(number + 28), &devices(1)), 0);
        assert!(held.accounts.capacity() <= 28, "{number}");
    }
    assert_eq!(held.accounts.len(), 28);
}

#[test]
fn an_account_over_the_count_is_not_taken_and_counts_as_lost() {
    let mut held = Held::new(SMALL);
    for number in 0..4 {
        held.put(&account(number), &devices(1));
    }
    assert!(!held.is_behind());
    assert_eq!(held.put(&account(4), &devices(3)), 0);
    assert_eq!(ids(&held, 4), [0; 0]);
    assert_eq!((held.is_behind(), held.losses()), (true, 1));
    assert_eq!(
        held.put(&account(3), &devices(2)),
        0,
        "one that is there stays"
    );
    held.put(&account(0), &[]);
    assert_eq!(held.put(&account(4), &devices(3)), 0);
}

#[test]
fn the_highest_ids_go_out_when_the_extra_places_are_taken() {
    let mut held = Held::new(SMALL);
    assert_eq!(held.put(&account(0), &devices(11)), 1);
    assert_eq!(ids(&held, 0), (1..=10).collect::<Vec<u8>>());
    assert_eq!(
        held.put(&account(1), &devices(9)),
        1,
        "no extra place is left"
    );
    assert_eq!(ids(&held, 1), (1..=8).collect::<Vec<u8>>());
    assert_eq!(held.put(&account(2), &devices(8)), 0);
    // The places come back with a shorter list, with the account, and at a new read.
    assert_eq!(held.put(&account(0), &devices(9)), 0);
    assert_eq!(held.put(&account(1), &devices(9)), 0);
    assert_eq!(
        held.put(&account(1), &devices(9)),
        0,
        "its own place counts once"
    );
    held.lose(&account(0));
    assert_eq!(held.put(&account(2), &devices(9)), 0);
    assert_eq!(held.extra_in_use, 2);
}

#[test]
fn only_the_account_the_id_and_the_key_together_pass() {
    let mut held = Held::new(SMALL);
    held.put(&account(0), &[device(2), device(5)]);
    held.put(&account(1), &[device(3)]);
    assert!(passes(&held, 0, device(2)) && passes(&held, 0, device(5)));
    assert!(!passes(&held, 0, device(3)), "a device of another account");
    assert!(
        !passes(&held, 0, Device { id: 5, ..device(2) }),
        "the id of another"
    );
    assert!(!passes(&held, 2, device(2)), "an account that is not there");
    for number in [0, 2] {
        assert!(
            !passes(&held, number, NOBODY),
            "what a claim is compared with"
        );
    }
}

#[test]
fn an_account_that_is_lost_goes_out_and_only_the_first_loss_is_news() {
    let mut held = Held::new(SMALL);
    held.put(&account(0), &devices(1));
    held.put(&account(1), &devices(1));
    assert!(!held.is_behind());
    assert!(held.lose(&account(0)));
    assert!(!held.lose(&account(0)));
    assert!(held.is_behind());
    assert_eq!((ids(&held, 0), ids(&held, 1)), (vec![], vec![1]));
}

#[test]
fn a_loss_after_the_read_of_every_account_began_keeps_the_table_behind() {
    let mut held = Held::new(SMALL);
    held.lose(&account(1));
    let before = held.losses();
    assert!(!held.lose(&account(2)), "the first loss was told already");
    held.caught_up(before);
    assert!(held.is_behind());
    held.caught_up(held.losses());
    assert!(!held.is_behind());
    assert!(held.lose(&account(1)), "the first loss since then");
}
