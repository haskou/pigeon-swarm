// SPDX-License-Identifier: AGPL-3.0-only
//! The cap of one sender through the public API: a sender at its cap gives its oldest shown entry
//! up before any owed one, another sender loses nothing, and the payload at the cap is shown.

use pigeon_core::seen_messages::PER_SENDER_CAP;
use pigeon_store::seen_messages::{Seen, insert_owed_in, insert_shown_in};

use super::support::{account_a, id, owed, seen, sender_time, show};
use crate::shared::Profile;

fn cap() -> u16 {
    u16::try_from(PER_SENDER_CAP).unwrap()
}

/// Fills `account` to its cap in one transaction: the owed entry 0 first seen at 1, then shown
/// entries 1.. first seen at 100 + number.
fn fill_with_one_owed(profile: &Profile) {
    profile
        .database
        .transaction(|transaction| {
            insert_owed_in(transaction, &account_a(), &id(0), &owed(1))?;
            for number in 1..cap() {
                insert_shown_in(
                    transaction,
                    &account_a(),
                    &id(number),
                    100 + u64::from(number),
                    sender_time(100 + u64::from(number)),
                )?;
            }
            Ok::<_, pigeon_store::error::StoreError>(())
        })
        .unwrap();
}

#[test]
fn the_payload_that_reaches_the_cap_of_its_sender_is_shown_and_the_oldest_shown_entry_goes() {
    let profile = Profile::new();
    fill_with_one_owed(&profile);
    assert!(show(&profile.database, &account_a(), cap(), 9_999));
    assert!(matches!(
        seen(&profile.database, &account_a(), cap()),
        Some(Seen::Shown { .. })
    ));
    assert_eq!(
        seen(&profile.database, &account_a(), 1),
        None,
        "oldest shown goes"
    );
    assert!(seen(&profile.database, &account_a(), 2).is_some());
    assert!(
        matches!(
            seen(&profile.database, &account_a(), 0),
            Some(Seen::Owed(_))
        ),
        "the owed entry stays while a shown one can go"
    );
}

#[test]
fn the_next_insert_at_the_cap_keeps_the_sender_at_the_cap() {
    let profile = Profile::new();
    fill_with_one_owed(&profile);
    for extra in 0..3 {
        assert!(show(&profile.database, &account_a(), cap() + extra, 9_999));
    }
    let held = (0..cap() + 3)
        .filter(|number| seen(&profile.database, &account_a(), *number).is_some())
        .count();
    assert_eq!(held, PER_SENDER_CAP);
}
