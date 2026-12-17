// SPDX-License-Identifier: AGPL-3.0-only
//! The share of one source key: its figure, the allowance after a restart, the
//! release of a removed mailbox and the shared key of a source-less request.

use super::*;

const fn prefix(n: u32) -> SourcePrefix {
    SourcePrefix::V4(n)
}

fn id(byte: u8) -> MailboxId {
    MailboxId::new([byte; 32])
}

fn slots(max_mailboxes: u64) -> NonZeroU64 {
    NonZeroU64::new(max_mailboxes).unwrap()
}

fn divisor(divisor: u32) -> PrefixDivisor {
    PrefixDivisor::new(divisor).unwrap()
}

/// `count` mailboxes taken by `source`, with ids from `first` up.
fn take(share: &mut PrefixShare, source: Option<SourcePrefix>, first: u8, count: u8) {
    for byte in first..first + count {
        share.charge(source, id(byte));
    }
}

/// How many more mailboxes `source` may take under `share_value`, one by one.
fn room_of(share: &mut PrefixShare, source: Option<SourcePrefix>, share_value: u64) -> u64 {
    let mut taken: u64 = 0;
    while share.has_room(source, share_value) && taken < 1_000 {
        let mut bytes = [0xA0; 32];
        bytes[..8].copy_from_slice(&taken.to_be_bytes());
        share.charge(source, MailboxId::new(bytes));
        taken += 1;
    }
    taken
}

#[test]
fn the_share_is_max_of_eight_and_max_mailboxes_over_the_divisor() {
    // (max_mailboxes, divisor, share)
    let cases = [
        (1_024, 64, 16),
        (1_024, 2, 512),
        (1_024, 1_024, 8),
        (100, 64, 8),
        (10_000, 1_024, 9),
        (10_000, 64, 156),
        // Below the floor the share is the whole node.
        (4, 64, 4),
        (1, 2, 1),
        (8, 2, 8),
        (9, 2, 8),
    ];
    for (max_mailboxes, divisor_value, expected) in cases {
        assert_eq!(
            share_of(slots(max_mailboxes), divisor(divisor_value)),
            expected,
            "{max_mailboxes} slots over {divisor_value}"
        );
    }
}

#[test]
fn the_divisor_setting_refuses_values_outside_2_to_1024() {
    for refused in [0, 1, 1_025, u32::MAX] {
        assert_eq!(
            PrefixDivisor::new(refused),
            Err(PrefixDivisorError),
            "{refused}"
        );
    }
    for accepted in [2, 64, 1_024] {
        assert_eq!(PrefixDivisor::new(accepted).unwrap().get(), accepted);
    }
    assert_eq!(PrefixDivisor::default().get(), 64);
}

#[test]
fn a_key_stops_at_its_share_and_another_key_still_has_room() {
    let mut share = PrefixShare::default();
    take(&mut share, Some(prefix(1)), 1, 15);
    assert!(share.has_room(Some(prefix(1)), 16));
    take(&mut share, Some(prefix(1)), 100, 1);
    assert!(!share.has_room(Some(prefix(1)), 16));
    assert!(share.has_room(Some(prefix(2)), 16));
}

#[test]
fn a_removed_mailbox_returns_its_place_to_its_prefix() {
    let mut share = PrefixShare::default();
    take(&mut share, Some(prefix(1)), 1, 8);
    assert!(!share.has_room(Some(prefix(1)), 8));
    share.release(&id(3));
    assert!(share.has_room(Some(prefix(1)), 8));
    // A second release of the same mailbox gives nothing back.
    share.release(&id(3));
    take(&mut share, Some(prefix(1)), 50, 1);
    assert!(!share.has_room(Some(prefix(1)), 8));
}

#[test]
fn a_register_with_no_source_counts_under_one_shared_key() {
    let mut share = PrefixShare::default();
    take(&mut share, None, 1, 8);
    assert!(!share.has_room(None, 8), "the sourceless key is not exempt");
    assert!(
        share.has_room(Some(prefix(1)), 8),
        "and not the key of a prefix"
    );
}

#[test]
fn after_a_restart_a_key_may_take_its_share_less_what_was_held_down_to_eight() {
    // S = 16: a held node of 16 leaves 8, a held node of 4 leaves 12, an
    // empty node leaves 16, and no held count leaves less than 8.
    let cases = [(0, 16), (4, 12), (8, 8), (16, 8), (1_000, 8)];
    for (held, expected) in cases {
        let mut share = PrefixShare::after_restart(held);
        assert_eq!(
            room_of(&mut share, Some(prefix(1)), 16),
            expected,
            "held {held}"
        );
    }
}

#[test]
fn a_share_below_the_floor_is_not_reduced_by_what_was_held() {
    let mut share = PrefixShare::after_restart(3);
    assert_eq!(room_of(&mut share, Some(prefix(1)), 4), 4);
}

#[test]
fn removing_a_mailbox_held_before_the_restart_widens_every_allowance() {
    // S = 16: 16 - min(12, 8) = 8.
    assert_eq!(
        room_of(&mut PrefixShare::after_restart(12), Some(prefix(1)), 16),
        8
    );
    let mut share = PrefixShare::after_restart(12);
    for byte in 0..8_u8 {
        share.release(&id(byte));
    }
    // U = 4: 16 - 4 = 12.
    assert_eq!(room_of(&mut share, Some(prefix(1)), 16), 12);
}

#[test]
fn the_debug_form_counts_and_names_no_key_or_mailbox() {
    let mut share = PrefixShare::after_restart(2);
    take(&mut share, Some(prefix(0xAABB_CCDD)), 0xEE, 1);
    let text = format!("{share:?}");
    assert!(text.contains("mailboxes: 1"), "{text}");
    for hidden in ["238", "ee", "AABB", "aabb", "2864434397"] {
        assert!(!text.contains(hidden), "{hidden} in {text}");
    }
}
