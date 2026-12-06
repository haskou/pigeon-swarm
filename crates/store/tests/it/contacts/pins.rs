// SPDX-License-Identifier: AGPL-3.0-only
//! The reload guard of a record: guards with pins and allowed keys, and the moves between them.

use super::support::{
    ALICE_SEED, Profile, account_of, checkpointed, contact, revoked_key, stored, stored_format,
    with_revoked,
};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_store::contacts::{ContactRecord, RevokedKey, replace};
use pigeon_store::error::{ContactError, StoreError};

/// `record` with `allowed` and `pinned` pairs as its reload guard, and the
/// checkpoint of every key it then holds.
fn guarded(record: ContactRecord, allowed: &[RevokedKey], pinned: &[RevokedKey]) -> ContactRecord {
    checkpointed(
        record
            .with_reload_guard(allowed.to_vec(), pinned.to_vec())
            .unwrap(),
    )
}

/// A contact that holds the list of `version` and `pinned` as its one pin: the
/// account, its pin, the profile that stores it and the record stored.
fn contact_with_a_pin(
    version: u64,
    pinned: RevokedKey,
) -> (Profile, AccountId, IdentityPqPublicKey, ContactRecord) {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = guarded(
        contact(&pin, (1, b"doc"), (version, b"list")),
        &[],
        &[pinned],
    );
    replace(&profile.database, &alice, None, &held).unwrap();
    (profile, alice, pin, held)
}

/// The same pair under another id.
fn under_id(pair: RevokedKey, id: u8) -> RevokedKey {
    (DeviceId::new(id).unwrap(), pair.1)
}

#[test]
fn a_guarded_record_loads_back_byte_for_byte_after_a_restart() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = guarded(
        with_revoked(
            contact(&pin, (2, b"doc v2"), (6, b"list v6")),
            &[revoked_key(9)],
        ),
        &[revoked_key(1), revoked_key(2)],
        &[revoked_key(3)],
    );
    replace(&profile.database, &alice, None, &held).unwrap();

    profile.restart();

    let loaded = stored(&profile.database, &alice);
    assert!(loaded == held);
    assert_eq!(stored_format(&profile, &alice), 5);
    // The compare-and-swap matches the stored bytes only if decoding and
    // encoding again give them back exactly.
    replace(&profile.database, &alice, Some(&loaded), &loaded).unwrap();
    let guard = loaded.reload_guard().expect("a guard");
    assert_eq!((guard.allowed().len(), guard.pinned().len()), (2, 1));
}

#[test]
fn a_guard_with_two_pins_under_one_id_round_trips_and_loads() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let held = guarded(
        contact(&pin, (1, b"doc"), (6, b"list v6")),
        &[],
        &[revoked_key(5), revoked_key(5)],
    );
    replace(&profile.database, &alice, None, &held).unwrap();

    profile.restart();

    let loaded = stored(&profile.database, &alice);
    assert!(loaded == held);
    let pinned = loaded.reload_guard().expect("a guard").pinned();
    assert_eq!((pinned.len(), pinned[0].0), (2, pinned[1].0));
}

#[test]
fn a_lifted_pin_moved_to_allowed_at_a_higher_version_is_accepted() {
    let pinned = revoked_key(2);
    // To a record that still holds a guard, and to one that holds none.
    for lifted in [true, false] {
        let (profile, alice, pin, held) = contact_with_a_pin(5, pinned);
        let newer = contact(&pin, (1, b"doc"), (6, b"list v6"));
        let newer = if lifted {
            guarded(newer, &[pinned], &[])
        } else {
            newer
        };

        replace(&profile.database, &alice, Some(&held), &newer).unwrap();

        assert!(stored(&profile.database, &alice) == newer);
    }
}

#[test]
fn the_same_at_an_equal_version_is_refused() {
    let pinned = revoked_key(2);
    let (profile, alice, pin, held) = contact_with_a_pin(5, pinned);
    // Equal version, equal bytes: the pin moved to the allowed pairs, and the
    // guard stripped altogether.
    let same_list = contact(&pin, (1, b"doc"), (5, b"list"));
    for newer in [guarded(same_list.clone(), &[pinned], &[]), same_list] {
        assert_eq!(
            replace(&profile.database, &alice, Some(&held), &newer),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    assert!(stored(&profile.database, &alice) == held);
}

#[test]
fn a_pin_whose_id_rises_is_refused() {
    let pinned = revoked_key(2);
    let (profile, alice, pin, held) = contact_with_a_pin(5, pinned);
    let higher = under_id(pinned, 3);
    let newer = contact(&pin, (1, b"doc"), (6, b"list v6"));
    // As a pin and as an allowed pair of a newer list.
    for replacement in [
        guarded(newer.clone(), &[], &[higher]),
        guarded(newer, &[higher], &[]),
    ] {
        assert_eq!(
            replace(&profile.database, &alice, Some(&held), &replacement),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    assert!(stored(&profile.database, &alice) == held);
}

#[test]
fn a_guarded_replacement_that_drops_a_held_pin_or_allowed_key_is_refused() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let (allowed, pinned) = (revoked_key(1), revoked_key(2));
    let held = guarded(
        contact(&pin, (1, b"doc"), (5, b"list")),
        &[allowed],
        &[pinned],
    );
    replace(&profile.database, &alice, None, &held).unwrap();
    let newer = contact(&pin, (1, b"doc"), (6, b"list v6"));

    // Newer lists with a guard that forgets the pin, forgets the allowed pair,
    // or both.
    for replacement in [
        guarded(newer.clone(), &[allowed], &[]),
        guarded(newer.clone(), &[], &[pinned]),
        guarded(newer.clone(), &[], &[]),
    ] {
        assert_eq!(
            replace(&profile.database, &alice, Some(&held), &replacement),
            Err(StoreError::Contact(ContactError::ContactNotNewer))
        );
    }

    // Control: a guard that keeps both is accepted at the newer version.
    let keeps_both = guarded(newer, &[allowed, pinned], &[]);
    replace(&profile.database, &alice, Some(&held), &keeps_both).unwrap();
}

#[test]
fn a_pinned_key_moved_to_the_revoked_set_is_accepted() {
    let pinned = revoked_key(2);
    // At the same version, with a guard and without one.
    for keeps_a_guard in [true, false] {
        let (profile, alice, pin, held) = contact_with_a_pin(5, pinned);
        let revoking = with_revoked(contact(&pin, (1, b"doc"), (5, b"list")), &[pinned]);
        let newer = if keeps_a_guard {
            guarded(revoking, &[], &[])
        } else {
            revoking
        };

        replace(&profile.database, &alice, Some(&held), &newer).unwrap();

        assert!(stored(&profile.database, &alice) == newer);
    }
}
