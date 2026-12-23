// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::history::charge::ROW_OVERHEAD;

fn account(first_byte: u8) -> AccountBytes {
    let mut account = [0; ACCOUNT_ID_LEN];
    account[0] = first_byte;
    account
}

fn head(first_byte: u8, first_seen: u64) -> HeadRead {
    HeadRead::new(account(first_byte), first_seen, vec![first_byte, 7])
}

fn evicted(admission: Result<Admission, RequestRefusal>) -> EvictionToken {
    match admission {
        Ok(Admission::Evict(token)) => token,
        other => panic!("a victim was expected, got {other:?}"),
    }
}

#[test]
fn the_bounds_are_the_values_of_the_rule() {
    assert_eq!(REQUEST_CAP, 64);
    assert_eq!(SESSION_BYTES_BOUND, 262_144);
}

#[test]
fn a_request_cap_is_the_full_cap_or_a_lower_one_and_nothing_else() {
    assert_eq!(RequestCap::FULL.get(), REQUEST_CAP);
    assert_eq!(RequestCap::lowered(0), None);
    assert_eq!(RequestCap::lowered(1).map(RequestCap::get), Some(1));
    assert_eq!(RequestCap::lowered(4).map(RequestCap::get), Some(4));
    assert_eq!(
        RequestCap::lowered(REQUEST_CAP),
        Some(RequestCap::FULL),
        "the full cap is the highest value"
    );
    assert_eq!(RequestCap::lowered(REQUEST_CAP + 1), None);
    assert_eq!(RequestCap::lowered(usize::MAX), None);
}

#[test]
fn a_profile_below_the_cap_has_room_whatever_the_heads_say() {
    let cap = RequestCap::lowered(3).unwrap();
    let heads = [head(1, 10), head(2, 20)];
    assert!(!needs_eviction(cap, 2));
    assert!(matches!(
        admit(cap, &account(9), 2, &heads),
        Ok(Admission::Room)
    ));
    assert!(matches!(
        admit(cap, &account(9), 0, &[]),
        Ok(Admission::Room)
    ));
}

#[test]
fn a_profile_at_the_cap_needs_a_victim() {
    let cap = RequestCap::lowered(3).unwrap();
    assert!(needs_eviction(cap, 3));
    assert!(needs_eviction(cap, 4));
}

#[test]
fn the_victim_is_the_request_first_seen_longest_ago() {
    let cap = RequestCap::lowered(3).unwrap();
    let heads = [head(1, 30), head(2, 10), head(3, 20)];
    let token = evicted(admit(cap, &account(9), 3, &heads));
    assert_eq!(token.into_parts().0, account(2));
}

#[test]
fn the_token_carries_the_head_bytes_and_the_count_it_was_decided_at() {
    let cap = RequestCap::lowered(3).unwrap();
    let heads = [head(1, 30), head(2, 10), head(3, 20)];
    let token = evicted(admit(cap, &account(9), 3, &heads));
    assert_eq!(token.into_parts(), (account(2), vec![2, 7], 3));
    let wider = evicted(admit(cap, &account(9), 5, &heads));
    assert_eq!(wider.into_parts().2, 5);
}

#[test]
fn equal_first_seen_times_go_to_the_lowest_account() {
    let cap = RequestCap::lowered(3).unwrap();
    let heads = [head(7, 10), head(3, 10), head(5, 10)];
    let token = evicted(admit(cap, &account(9), 3, &heads));
    assert_eq!(token.into_parts(), (account(3), vec![3, 7], 3));
}

#[test]
fn a_tie_is_decided_by_the_account_and_never_by_the_order_of_the_heads() {
    let cap = RequestCap::lowered(2).unwrap();
    let forward = [head(1, 10), head(2, 10)];
    let backward = [head(2, 10), head(1, 10)];
    assert_eq!(
        evicted(admit(cap, &account(9), 2, &forward)).into_parts().0,
        account(1)
    );
    assert_eq!(
        evicted(admit(cap, &account(9), 2, &backward))
            .into_parts()
            .0,
        account(1)
    );
}

#[test]
fn a_first_seen_time_in_the_future_goes_only_when_it_is_the_oldest() {
    let cap = RequestCap::lowered(2).unwrap();
    let ahead = u64::MAX;
    let kept = [head(1, ahead), head(2, 5)];
    assert_eq!(
        evicted(admit(cap, &account(9), 2, &kept)).into_parts().0,
        account(2),
        "an older request goes before one first seen in the future"
    );
    let alone = [head(1, ahead), head(3, ahead)];
    assert_eq!(
        evicted(admit(cap, &account(9), 2, &alone)).into_parts().0,
        account(1),
        "among futures the lowest account goes"
    );
}

#[test]
fn the_new_request_is_never_its_own_victim() {
    let cap = RequestCap::lowered(2).unwrap();
    let heads = [head(1, 1), head(2, 50)];
    let token = evicted(admit(cap, &account(1), 2, &heads));
    assert_eq!(
        token.into_parts().0,
        account(2),
        "the oldest head is the newcomer's"
    );
}

#[test]
fn a_full_profile_with_nothing_to_evict_refuses_the_request() {
    let cap = RequestCap::lowered(2).unwrap();
    assert_eq!(
        admit(cap, &account(9), 2, &[]).unwrap_err(),
        RequestRefusal::CapFull
    );
    assert_eq!(
        admit(cap, &account(1), 2, &[head(1, 1)]).unwrap_err(),
        RequestRefusal::CapFull,
        "the only head is the newcomer's"
    );
}

#[test]
fn the_session_bytes_are_admitted_at_the_bound_and_refused_one_past_it() {
    assert_eq!(check_session_bytes(0), Ok(()));
    assert_eq!(check_session_bytes(SESSION_BYTES_BOUND - 1), Ok(()));
    assert_eq!(check_session_bytes(SESSION_BYTES_BOUND), Ok(()));
    assert_eq!(
        check_session_bytes(SESSION_BYTES_BOUND + 1),
        Err(RequestRefusal::SessionTooLarge)
    );
    assert_eq!(
        check_session_bytes(u64::MAX),
        Err(RequestRefusal::SessionTooLarge)
    );
}

#[test]
fn a_head_read_names_its_account_and_a_token_its_victim() {
    let read = head(5, 1);
    assert_eq!(*read.account(), account(5));
    let cap = RequestCap::lowered(1).unwrap();
    let token = evicted(admit(cap, &account(9), 1, &[read]));
    assert_eq!(*token.victim(), account(5));
}

#[test]
fn the_token_shows_no_account_in_its_debug_text() {
    let cap = RequestCap::lowered(1).unwrap();
    let token = evicted(admit(cap, &account(9), 1, &[head(0xAB, 1)]));
    let shown = format!("{token:?}");
    assert!(shown.contains("head_len: 2") && shown.contains("count: 1"));
    assert!(!shown.contains("171"), "{shown}");
}

/// Every combination of the three facts, with who has them.
const SENDERS: [(&str, KnownSender, bool); 8] = [
    (
        "an unknown account, a deleted contact, a deleted or evicted request",
        known(false, false, false),
        true,
    ),
    (
        "a contact that was only looked up, or an open request",
        known(false, false, true),
        false,
    ),
    (
        "a correspondent carried by a linking, with no contact row",
        known(false, true, false),
        false,
    ),
    (
        "a contact the user added, wrote to, replied to or accepted",
        known(false, true, true),
        false,
    ),
    (
        "another device of the own account",
        known(true, false, false),
        false,
    ),
    (
        "the own account with a contact row",
        known(true, false, true),
        false,
    ),
    (
        "the own account with a correspondent record",
        known(true, true, false),
        false,
    ),
    (
        "the own account with both records",
        known(true, true, true),
        false,
    ),
];

const fn known(own_account: bool, correspondent: bool, contact: bool) -> KnownSender {
    KnownSender {
        own_account,
        correspondent,
        contact,
    }
}

#[test]
fn a_stranger_is_an_account_with_no_record_on_this_device_that_is_not_the_own_one() {
    for (who, sender, stranger) in SENDERS {
        assert_eq!(is_stranger(sender), stranger, "{who}");
    }
}

#[test]
fn the_setting_refuses_a_stranger_and_nobody_else() {
    for (who, sender, stranger) in SENDERS {
        let expected = if stranger {
            Err(RequestRefusal::Stranger)
        } else {
            Ok(())
        };
        assert_eq!(admit_sender(true, sender), expected, "{who}");
    }
}

#[test]
fn everybody_is_admitted_while_the_setting_is_off() {
    for (who, sender, _) in SENDERS {
        assert_eq!(admit_sender(false, sender), Ok(()), "{who}");
    }
}

#[test]
fn the_texts_of_a_request_are_charged_65_536_bytes_at_most_and_all_requests_4_mebibytes() {
    assert_eq!(REQUEST_TEXT_BYTES, 65_536);
    assert_eq!(REQUEST_TEXT_BYTES * REQUEST_CAP as u64, 4 * 1024 * 1024);
}

#[test]
fn a_text_that_brings_a_request_to_its_bound_fits_and_one_byte_more_does_not() {
    let nothing = Usage::default();
    let whole = REQUEST_TEXT_BYTES - ROW_OVERHEAD;
    let held = Usage::new(2, 3_000);
    let left = whole - held.charged();

    for (held, value_len, fits) in [
        (nothing, 1, true),
        (nothing, whole - 1, true),
        (nothing, whole, true),
        (nothing, whole + 1, false),
        (held, left, true),
        (held, left + 1, false),
        (Usage::new(1, whole), 1, false),
    ] {
        assert_eq!(
            request_text_fits(held, value_len),
            fits,
            "{held:?} and a text of {value_len} bytes"
        );
    }
}

#[test]
fn a_sum_that_overflows_is_a_request_at_its_bound() {
    let huge = Usage::new(u64::MAX, u64::MAX);
    assert!(!request_text_fits(huge, 1));
    assert!(!request_text_fits(Usage::default(), u64::MAX));
}
