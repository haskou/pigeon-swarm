// SPDX-License-Identifier: AGPL-3.0-only
//! The checkpoint of a contact's joined list in the contact record (spec
//! §3.10.4 points 7.1 and 7.7, row D22): the floor, the compacted count and
//! the `added_at` of every revoked key and reload pair round-trip through a
//! restart; each broken checkpoint is refused alone; a replacement drops only
//! the keys its floor covers and never lowers the floor or the count; a record
//! in a format without the checkpoint is local corruption (no old format is
//! read).

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_store::contacts::{ContactRecord, KeyAddedAt, RevokedKey, load, replace};
use pigeon_store::error::{ContactError, StoreError};

use super::support::{ALICE_SEED, Profile, account_of, contact, record_name, revoked_key, stored};

const MALFORMED: StoreError = StoreError::Contact(ContactError::ContactMalformed);
const NOT_NEWER: StoreError = StoreError::Contact(ContactError::ContactNotNewer);

/// The keys of one record: J revoked (id 4), L allowed (id 2), P pinned (id 5).
struct Keys {
    j: RevokedKey,
    l: RevokedKey,
    p: RevokedKey,
}

impl Keys {
    fn new() -> Self {
        Self {
            j: revoked_key(4),
            l: revoked_key(2),
            p: revoked_key(5),
        }
    }
}

/// A contact holding the list of `version`, J revoked and the guard of L
/// (allowed) and P (pinned), before its checkpoint is set.
fn holding(pin: &IdentityPqPublicKey, version: u64, keys: &Keys) -> ContactRecord {
    contact(pin, (1, b"doc"), (version, b"list"))
        .with_revoked_keys(vec![keys.j])
        .unwrap()
        .with_reload_guard(vec![keys.l], vec![keys.p])
        .unwrap()
}

/// The `added_at` of J, L and P.
fn added_at(keys: &Keys, j: u64, l: u64, p: u64) -> Vec<KeyAddedAt> {
    vec![(keys.j.1, j), (keys.l.1, l), (keys.p.1, p)]
}

fn key_of(pair: RevokedKey) -> DeviceAuthPublicKey {
    pair.1
}

#[test]
fn a_contact_round_trips_its_floor_count_and_added_at_values_across_a_restart() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let keys = Keys::new();
    let record = holding(&pin, 20, &keys)
        .with_checkpoint(15, 1, added_at(&keys, 16, 3, 7))
        .unwrap();
    replace(&profile.database, &alice, None, &record).unwrap();

    profile.restart();

    let loaded = stored(&profile.database, &alice);
    assert_eq!(loaded.floor(), 15);
    assert_eq!(loaded.compacted_count(), 1);
    assert_eq!(loaded.added_at(&key_of(keys.j)), Some(16));
    assert_eq!(loaded.added_at(&key_of(keys.l)), Some(3));
    assert_eq!(loaded.added_at(&key_of(keys.p)), Some(7));
    assert!(loaded == record, "the record loads back as stored");
}

#[test]
fn a_floor_and_an_added_at_above_the_stored_list_version_are_kept() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let keys = Keys::new();
    // The joined list holds v10; the floor 15 and J's `added_at` 18 came from a
    // verified list above it (the cap fallback, spec §3.10.4 point 6.3).
    let record = holding(&pin, 10, &keys)
        .with_checkpoint(15, 2, added_at(&keys, 18, 3, 7))
        .unwrap();
    replace(&profile.database, &alice, None, &record).unwrap();

    profile.restart();

    let loaded = stored(&profile.database, &alice);
    assert_eq!(loaded.floor(), 15);
    assert_eq!(loaded.compacted_count(), 2);
    assert_eq!(loaded.added_at(&key_of(keys.j)), Some(18));
}

#[test]
fn each_broken_checkpoint_is_refused_alone() {
    let (_, pin) = account_of(ALICE_SEED);
    let keys = Keys::new();
    let stranger = revoked_key(9);
    let cases: [(&str, u64, u32, Vec<KeyAddedAt>); 9] = [
        (
            "a floor with a count of 0",
            15,
            0,
            added_at(&keys, 16, 3, 7),
        ),
        ("a count with a floor of 0", 0, 1, added_at(&keys, 16, 3, 7)),
        (
            "an added_at of 0 for a revoked key",
            15,
            1,
            added_at(&keys, 0, 3, 7),
        ),
        (
            "an added_at of 0 for a pair",
            15,
            1,
            added_at(&keys, 16, 3, 0),
        ),
        (
            "a revoked key below the floor (the floor revokes it, row D22)",
            15,
            1,
            added_at(&keys, 14, 3, 7),
        ),
        (
            "a revoked key without an added_at",
            15,
            1,
            vec![(keys.l.1, 3), (keys.p.1, 7)],
        ),
        (
            "a pair without an added_at",
            15,
            1,
            vec![(keys.j.1, 16), (keys.p.1, 7)],
        ),
        ("an added_at for a key the record does not hold", 15, 1, {
            let mut entries = added_at(&keys, 16, 3, 7);
            entries.push((stranger.1, 5));
            entries
        }),
        ("two added_at values for one key", 15, 1, {
            let mut entries = added_at(&keys, 16, 3, 7);
            entries.push((keys.l.1, 4));
            entries
        }),
    ];

    for (case, floor, count, entries) in cases {
        let outcome = holding(&pin, 20, &keys).with_checkpoint(floor, count, entries);
        assert!(
            matches!(&outcome, Err(error) if *error == MALFORMED),
            "{case} must be refused as malformed"
        );
    }
}

#[test]
fn each_bound_of_the_checkpoint_holds_at_its_edge() {
    let mut profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let keys = Keys::new();
    // No floor and no count; J exactly at the floor; a pair below the floor
    // (a live key is not revoked by a floor the record already holds).
    let none = holding(&pin, 20, &keys)
        .with_checkpoint(0, 0, added_at(&keys, 1, 1, 1))
        .unwrap();
    let at_the_floor = holding(&pin, 20, &keys)
        .with_checkpoint(15, 1, added_at(&keys, 15, 3, 7))
        .unwrap();

    assert_eq!(none.floor(), 0);
    assert_eq!(none.added_at(&key_of(keys.j)), Some(1));
    assert_eq!(at_the_floor.floor(), 15);
    assert_eq!(at_the_floor.added_at(&key_of(keys.j)), Some(15));
    replace(&profile.database, &alice, None, &at_the_floor).unwrap();
    profile.restart();
    assert!(stored(&profile.database, &alice) == at_the_floor);
}

#[test]
fn a_record_whose_revoked_keys_or_pairs_carry_no_added_at_is_refused_by_replace() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let keys = Keys::new();
    let without = holding(&pin, 20, &keys);

    let outcome = replace(&profile.database, &alice, None, &without);

    assert_eq!(
        outcome,
        Err(MALFORMED),
        "a held key with no added_at could never be dropped by a later floor"
    );
    assert!(load(&profile.database, &alice).unwrap().is_none());
}

/// A stored contact: list v10, revoked K (`added_at` 1) and J (`added_at`
/// 12), no guard, no floor.
fn held_with_two_revoked(
    profile: &Profile,
) -> (
    pigeon_crypto::account::AccountId,
    IdentityPqPublicKey,
    RevokedKey,
    RevokedKey,
    ContactRecord,
) {
    let (alice, pin) = account_of(ALICE_SEED);
    let (k, j) = (revoked_key(1), revoked_key(4));
    let held = contact(&pin, (1, b"doc"), (10, b"list v10"))
        .with_revoked_keys(vec![k, j])
        .unwrap()
        .with_checkpoint(0, 0, vec![(k.1, 1), (j.1, 12)])
        .unwrap();
    replace(&profile.database, &alice, None, &held).unwrap();
    (alice, pin, k, j, held)
}

#[test]
fn a_replacement_drops_a_revoked_key_only_when_its_floor_covers_it() {
    let profile = Profile::new();
    let (alice, pin, k, j, held) = held_with_two_revoked(&profile);
    let dropping_k = contact(&pin, (1, b"doc"), (20, b"list v20"))
        .with_revoked_keys(vec![j])
        .unwrap()
        .with_checkpoint(5, 1, vec![(j.1, 12)])
        .unwrap();
    let dropping_j = contact(&pin, (1, b"doc"), (20, b"list v20"))
        .with_revoked_keys(vec![k])
        .unwrap()
        .with_checkpoint(0, 0, vec![(k.1, 1)])
        .unwrap();

    assert_eq!(
        replace(&profile.database, &alice, Some(&held), &dropping_j),
        Err(NOT_NEWER),
        "J (added_at 12) is not below the floor 0: a revocation is never forgotten"
    );
    assert_eq!(
        replace(&profile.database, &alice, Some(&held), &dropping_k),
        Ok(()),
        "K (added_at 1) is below the floor 5: the floor revokes it, so it may leave"
    );

    let loaded = stored(&profile.database, &alice);
    assert_eq!(loaded.revoked_keys(), [j]);
    assert_eq!(loaded.floor(), 5);
}

#[test]
fn a_replacement_never_lowers_the_floor_or_the_count() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let j = revoked_key(4);
    let at = |version: u64, floor: u64, count: u32| {
        contact(&pin, (1, b"doc"), (version, b"list"))
            .with_revoked_keys(vec![j])
            .unwrap()
            .with_checkpoint(floor, count, vec![(j.1, 16)])
            .unwrap()
    };
    let held = at(20, 15, 2);
    replace(&profile.database, &alice, None, &held).unwrap();

    assert_eq!(
        replace(&profile.database, &alice, Some(&held), &at(21, 14, 2)),
        Err(NOT_NEWER),
        "a lower floor"
    );
    assert_eq!(
        replace(&profile.database, &alice, Some(&held), &at(21, 15, 1)),
        Err(NOT_NEWER),
        "a lower count"
    );
    assert_eq!(
        replace(&profile.database, &alice, Some(&held), &at(21, 15, 2)),
        Ok(()),
        "an equal floor and count"
    );
    assert_eq!(stored(&profile.database, &alice).floor(), 15);
}

#[test]
fn a_replacement_drops_a_pin_only_when_its_floor_covers_it() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let p = revoked_key(5);
    let held = contact(&pin, (1, b"doc"), (10, b"list v10"))
        .with_reload_guard(Vec::new(), vec![p])
        .unwrap()
        .with_checkpoint(0, 0, vec![(p.1, 7)])
        .unwrap();
    replace(&profile.database, &alice, None, &held).unwrap();
    let without_the_pin = |floor: u64| {
        contact(&pin, (1, b"doc"), (20, b"list v20"))
            .with_reload_guard(Vec::new(), Vec::new())
            .unwrap()
            .with_checkpoint(floor, 1, Vec::new())
            .unwrap()
    };

    assert_eq!(
        replace(&profile.database, &alice, Some(&held), &without_the_pin(7)),
        Err(NOT_NEWER),
        "P (added_at 7) is not below the floor 7"
    );
    assert_eq!(
        replace(&profile.database, &alice, Some(&held), &without_the_pin(8)),
        Ok(()),
        "P (added_at 7) is below the floor 8: the floor revokes it, so it may leave"
    );
    assert_eq!(stored(&profile.database, &alice).floor(), 8);
}

/// The bytes of a contact record in one of the formats before the checkpoint
/// (1: no revoked key, 3: revoked keys, 4: reload guard), as earlier builds
/// wrote them: format, both versions, the pin, both lengths, the revoked count
/// (3 and 4), both records, the revoked pairs, then (4) the allowed count, the
/// allowed pairs, the pinned count and the pinned pairs.
fn earlier_format(format: u8, pin: &IdentityPqPublicKey, revoked: &[RevokedKey]) -> Vec<u8> {
    let (doc, list): (&[u8], &[u8]) = (b"doc", b"list v10");
    let mut out = vec![format];
    out.extend_from_slice(&1_u64.to_be_bytes());
    out.extend_from_slice(&10_u64.to_be_bytes());
    out.extend_from_slice(pin.as_bytes());
    out.extend_from_slice(&u32::try_from(doc.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&u32::try_from(list.len()).unwrap().to_be_bytes());
    if format != 1 {
        out.extend_from_slice(&u16::try_from(revoked.len()).unwrap().to_be_bytes());
    }
    out.extend_from_slice(doc);
    out.extend_from_slice(list);
    for (device_id, key) in revoked {
        out.push(device_id.get());
        out.extend_from_slice(&key.serialize());
    }
    if format == 4 {
        out.push(0);
        out.extend_from_slice(&0_u16.to_be_bytes());
    }
    out
}

#[test]
fn a_record_in_a_format_without_the_checkpoint_is_local_corruption() {
    let profile = Profile::new();
    let (alice, pin) = account_of(ALICE_SEED);
    let revoked = [revoked_key(4)];

    for (format, keys) in [(1, &revoked[..0]), (3, &revoked[..]), (4, &revoked[..])] {
        profile
            .database
            .put(&record_name(&alice), &earlier_format(format, &pin, keys))
            .unwrap();

        assert!(
            matches!(load(&profile.database, &alice), Err(error) if error == MALFORMED),
            "format {format} carries no checkpoint: no old format is read"
        );
    }
}
