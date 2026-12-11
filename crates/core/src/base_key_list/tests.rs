// SPDX-License-Identifier: AGPL-3.0-only

use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_crypto::device::DeviceId;

use super::*;

fn account(first_byte: u8) -> AccountBytes {
    let mut account = [0; ACCOUNT_ID_LEN];
    account[0] = first_byte;
    account
}

/// A read of a list of `live` live entries under `owner`, stored as two marker bytes.
fn read(owner: BaseKeyOwner, live: usize) -> BaseKeyListRead {
    BaseKeyListRead::new(owner, Some(vec![1, 7]), live, Vec::new())
}

fn fits(cap: AccountBaseKeyCap, owner: BaseKeyOwner, live: usize) -> bool {
    match base_key_room(cap, read(owner, live)) {
        Ok(_room) => true,
        Err(BaseKeysFull) => false,
    }
}

/// The highest id a device of an account may hold, read from the rule of `DeviceId`.
fn highest_device_id() -> usize {
    let highest = (1..=u8::MAX)
        .rev()
        .find(|id| DeviceId::new(*id).is_ok())
        .expect("some device id is valid");
    usize::from(highest)
}

#[test]
fn the_account_cap_is_two_fresh_states_for_each_device_id_and_a_request_holds_fewer() {
    assert_eq!(ACCOUNT_BASE_KEY_CAP, 2 * highest_device_id());
    assert_eq!(ACCOUNT_BASE_KEY_CAP, 254);
    assert_eq!(REQUEST_BASE_KEY_CAP, 64);
    const { assert!(REQUEST_BASE_KEY_CAP < ACCOUNT_BASE_KEY_CAP) };
    assert!(
        u8::try_from(ACCOUNT_BASE_KEY_CAP).is_ok(),
        "the count of a stored list is one byte"
    );
}

#[test]
fn an_account_base_key_cap_is_the_full_cap_or_a_lower_one_and_nothing_else() {
    assert_eq!(AccountBaseKeyCap::FULL.get(), ACCOUNT_BASE_KEY_CAP);
    assert_eq!(AccountBaseKeyCap::lowered(0), None);
    assert_eq!(
        AccountBaseKeyCap::lowered(1).map(AccountBaseKeyCap::get),
        Some(1)
    );
    assert_eq!(
        AccountBaseKeyCap::lowered(4).map(AccountBaseKeyCap::get),
        Some(4)
    );
    assert_eq!(
        AccountBaseKeyCap::lowered(ACCOUNT_BASE_KEY_CAP),
        Some(AccountBaseKeyCap::FULL),
        "the full cap is the highest value"
    );
    assert_eq!(AccountBaseKeyCap::lowered(ACCOUNT_BASE_KEY_CAP + 1), None);
    assert_eq!(AccountBaseKeyCap::lowered(usize::MAX), None);
}

#[test]
fn a_request_fits_one_below_its_cap_and_is_refused_at_it_and_above() {
    let owner = BaseKeyOwner::Request(account(1));
    let full = AccountBaseKeyCap::FULL;
    assert!(fits(full, owner, 0));
    assert!(fits(full, owner, 63));
    assert!(!fits(full, owner, 64));
    assert!(!fits(full, owner, 65));
}

#[test]
fn an_accepted_account_fits_one_below_its_cap_and_is_refused_at_it_and_above() {
    let owner = BaseKeyOwner::Accepted(account(2));
    let full = AccountBaseKeyCap::FULL;
    assert!(
        fits(full, owner, 64),
        "an accepted account is not held to the request cap"
    );
    assert!(fits(full, owner, 253));
    assert!(!fits(full, owner, 254));
    assert!(!fits(full, owner, 255));
}

#[test]
fn the_own_account_fits_one_below_its_cap_and_is_refused_at_it_and_above() {
    let owner = BaseKeyOwner::Own(account(3));
    let full = AccountBaseKeyCap::FULL;
    assert!(
        fits(full, owner, 64),
        "the own account is not held to the request cap"
    );
    assert!(fits(full, owner, 253));
    assert!(!fits(full, owner, 254));
    assert!(!fits(full, owner, 255));
}

#[test]
fn a_lowered_cap_bounds_every_owner_and_never_raises_the_request_cap() {
    let four = AccountBaseKeyCap::lowered(4).unwrap();
    for owner in [
        BaseKeyOwner::Request(account(1)),
        BaseKeyOwner::Accepted(account(2)),
        BaseKeyOwner::Own(account(3)),
    ] {
        assert!(fits(four, owner, 3), "{owner:?}");
        assert!(!fits(four, owner, 4), "{owner:?}");
    }
    let hundred = AccountBaseKeyCap::lowered(100).unwrap();
    assert!(fits(hundred, BaseKeyOwner::Request(account(1)), 63));
    assert!(!fits(hundred, BaseKeyOwner::Request(account(1)), 64));
    assert!(fits(hundred, BaseKeyOwner::Accepted(account(2)), 99));
    assert!(!fits(hundred, BaseKeyOwner::Accepted(account(2)), 100));
}

#[test]
fn the_limit_of_an_owner_is_its_cap_and_a_request_never_exceeds_its_own() {
    let full = AccountBaseKeyCap::FULL;
    assert_eq!(full.limit(&BaseKeyOwner::Request(account(1))), 64);
    assert_eq!(full.limit(&BaseKeyOwner::Accepted(account(2))), 254);
    assert_eq!(full.limit(&BaseKeyOwner::Own(account(3))), 254);
    let sixty_four = AccountBaseKeyCap::lowered(64).unwrap();
    assert_eq!(sixty_four.limit(&BaseKeyOwner::Request(account(1))), 64);
    let sixty_three = AccountBaseKeyCap::lowered(63).unwrap();
    assert_eq!(sixty_three.limit(&BaseKeyOwner::Request(account(1))), 63);
    assert_eq!(sixty_three.limit(&BaseKeyOwner::Accepted(account(2))), 63);
}

#[test]
fn the_room_hands_back_the_facts_it_was_decided_from_and_shows_only_their_lengths() {
    let owner = BaseKeyOwner::Accepted(account(9));
    let dead = vec![(3, 4), (5, 6)];
    let stored = Some(vec![1, 7, 7, 7]);
    let decided = BaseKeyListRead::new(owner, stored.clone(), 2, dead.clone());
    assert_eq!(decided.owner(), &owner);
    assert_eq!(decided.stored(), stored.as_deref());
    assert_eq!(decided.live(), 2);
    assert_eq!(decided.dead_pairs(), dead.as_slice());
    assert_eq!(
        BaseKeyListRead::new(owner, None, 0, Vec::new()).stored(),
        None
    );

    let room = base_key_room(AccountBaseKeyCap::FULL, decided.clone()).expect("room");
    assert_eq!(room.owner(), &owner);
    let shown = format!("{room:?}");
    assert!(
        shown.contains("stored_len: Some(4)") && shown.contains("live: 2"),
        "{shown}"
    );
    assert!(!shown.contains(&format!("{:?}", account(9))), "{shown}");
    assert_eq!(room.into_read(), decided);
}
