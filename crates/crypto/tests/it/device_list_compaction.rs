// SPDX-License-Identifier: AGPL-3.0-only
//! Tombstone compaction of a `DeviceList` through the public API of
//! `pigeon-crypto` (spec §3.10.4 point 7, ADR 0011 §2.6.1, ADR 0014 §2.4.1):
//! the canonical rules of the checkpoint before any work, the revocations a
//! floor implies, rollback across the checkpoint at a node and at a contact,
//! the stale step, forks, the join under floors and the node's stored join.
//!
//! Real `XEdDSA` and ML-DSA-87 keys, real device keys and real signatures; no
//! doubles. The writer API cannot write a list with a chosen floor and chosen
//! `added_at` values, so the lists are signed here with `dual_sign` over the
//! record's own signed message, as `identity_records_extras` does.
//!
//! The timeline most tests share, for one account:
//!
//! - v5: K listed (id 1, first listed at v1), L listed (id 2, at v3);
//! - v10: K revoked;
//! - v20: the checkpoint, floor 15 and one dropped tombstone (K's); L
//!   listed, M listed (id 3, at v16).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::LazyLock;

use proptest::prelude::*;

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::dual_signature::dual_sign;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_join::{AcceptOutcome, DeviceListJoin, StaleOutcome};
use pigeon_crypto::identity_records::device_list::{
    DeviceSet, DeviceStatus, StaleListOutcome, VerifiedDeviceList,
};
use pigeon_crypto::mothers::Account;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_crypto::work_count::{self, NO_WORK, WorkCounts};
use pigeon_proto::identity_records::{
    DEVICE_LIST_DOMAIN, DeviceEntry, DeviceList, DeviceState, IdentityRecordFields, RECORD_FORMAT,
    RecordEncodingError, RecordExtras, RecordSignature, Signed,
};

use crate::support::SEED_V1;

/// One entry of a list under test: id, key, revoked, `added_at`.
#[derive(Clone, Copy)]
struct Item {
    id: u8,
    key: DeviceAuthPublicKey,
    revoked: bool,
    added_at: u64,
}

const fn live(id: u8, key: DeviceAuthPublicKey, added_at: u64) -> Item {
    Item {
        id,
        key,
        revoked: false,
        added_at,
    }
}

const fn tombstone(id: u8, key: DeviceAuthPublicKey, added_at: u64) -> Item {
    Item {
        id,
        key,
        revoked: true,
        added_at,
    }
}

fn id(number: u8) -> DeviceId {
    DeviceId::new(number).expect("valid id")
}

/// The values of a list of `account`, entries in ascending key order.
fn fields(account: &Account, version: u64, floor: u64, count: u32, items: &[Item]) -> DeviceList {
    let mut devices: Vec<DeviceEntry> = items
        .iter()
        .map(|item| DeviceEntry {
            auth_public_key: item.key.serialize(),
            device_id: item.id,
            state: if item.revoked {
                DeviceState::Revoked
            } else {
                DeviceState::Listed
            },
            added_at: item.added_at,
        })
        .collect();
    devices.sort_by_key(|entry| entry.auth_public_key);
    DeviceList {
        account_id: account.account_id_bytes(),
        version,
        floor,
        compacted_count: count,
        devices,
        extras: RecordExtras::empty(),
    }
}

/// The encoded list, signed by the account over its own signed message.
fn list(account: &Account, version: u64, floor: u64, count: u32, items: &[Item]) -> Vec<u8> {
    let fields = fields(account, version, floor, count, items);
    let message = fields.signed_message().expect("valid list");
    let signature = dual_sign(
        account.identity(),
        account.identity_pq(),
        DEVICE_LIST_DOMAIN,
        &message[DEVICE_LIST_DOMAIN.as_bytes().len()..],
    )
    .expect("signs");
    Signed {
        fields,
        signature: RecordSignature::new(
            *signature.classical(),
            Box::new(*signature.post_quantum()),
        ),
    }
    .encode()
    .expect("encodes")
}

/// A contact that received `lists` in order, each newer than the last.
fn contact(account: &Account, lists: &[&[u8]]) -> VerifiedDeviceList {
    let mut held: Option<VerifiedDeviceList> = None;
    for bytes in lists {
        held =
            Some(VerifiedDeviceList::verify(bytes, account.keys(), held.as_ref()).expect("joins"));
    }
    held.expect("one list at least")
}

/// A node that accepted `lists` in order.
fn node(account: &Account, lists: &[&[u8]]) -> DeviceListJoin {
    let mut join: Option<DeviceListJoin> = None;
    for bytes in lists {
        join = match DeviceListJoin::accept(bytes, account.keys(), join.as_ref()).expect("verifies")
        {
            AcceptOutcome::Accepted(accepted) => Some(accepted),
            other => panic!("refused: {other:?}"),
        };
    }
    join.expect("one list at least")
}

fn is_active(devices: &DeviceSet, key: &DeviceAuthPublicKey) -> bool {
    matches!(devices.status(key), Some(DeviceStatus::Active(_)))
}

/// The shared timeline of the module documentation.
struct Timeline {
    account: Account,
    k: DeviceAuthPublicKey,
    l: DeviceAuthPublicKey,
    m: DeviceAuthPublicKey,
    v5: Vec<u8>,
    v10: Vec<u8>,
    v20: Vec<u8>,
}

impl Timeline {
    fn new() -> Self {
        let account = Account::of(SEED_V1);
        let (k, l, m) = (
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        );
        let v5 = list(&account, 5, 0, 0, &[live(1, k, 1), live(2, l, 3)]);
        let v10 = list(&account, 10, 0, 0, &[tombstone(1, k, 1), live(2, l, 3)]);
        let v20 = list(&account, 20, 15, 1, &[live(2, l, 3), live(3, m, 16)]);
        Self {
            account,
            k,
            l,
            m,
            v5,
            v10,
            v20,
        }
    }

    fn contact_at_v20(&self) -> VerifiedDeviceList {
        contact(&self.account, &[&self.v5, &self.v10, &self.v20])
    }

    fn node_at_v20(&self) -> DeviceListJoin {
        node(&self.account, &[&self.v5, &self.v10, &self.v20])
    }

    fn accept(&self, bytes: &[u8], join: &DeviceListJoin) -> AcceptOutcome {
        DeviceListJoin::accept(bytes, self.account.keys(), Some(join)).expect("verifies")
    }

    fn join(&self, bytes: &[u8], held: &VerifiedDeviceList) -> VerifiedDeviceList {
        VerifiedDeviceList::verify(bytes, self.account.keys(), Some(held)).expect("joins")
    }
}

/// The checkpoint as the verifier holds it after v20.
fn assert_checkpoint(devices: &DeviceSet, floor: u64, count: u32) {
    assert_eq!(devices.floor(), floor, "floor");
    assert_eq!(devices.compacted_count(), count, "compacted_count");
}

/// The encoded bytes of a list that breaks one canonical rule of the
/// checkpoint, with signatures of the right lengths that sign nothing: the
/// decoder must refuse it before it reads a key or a signature. Written field
/// by field from `identity.proto` in canonical protobuf (ascending field
/// numbers, no default written), so no codec under test builds them.
fn broken(account: &Account, key: &DeviceAuthPublicKey, rule: Rule) -> Vec<u8> {
    let (floor, count, revoked, added_at): (u64, u32, bool, u64) = match rule {
        Rule::FloorAboveVersion => (11, 1, false, 1),
        Rule::TombstoneBelowFloor => (5, 1, true, 4),
        Rule::AddedAtZero => (0, 0, false, 0),
        Rule::AddedAtAboveVersion => (0, 0, false, 11),
        Rule::CountWithoutFloor => (0, 1, false, 1),
        Rule::FloorWithoutCount => (5, 0, false, 1),
    };
    let mut entry = Vec::new();
    bytes_field(&mut entry, 1, &key.serialize());
    varint_field(&mut entry, 2, 1);
    varint_field(&mut entry, 3, u64::from(revoked));
    varint_field(&mut entry, 4, added_at);
    let mut list = Vec::new();
    bytes_field(&mut list, 1, &account.account_id_bytes());
    varint_field(&mut list, 2, 10);
    bytes_field(&mut list, 3, &entry);
    bytes_field(&mut list, 4, &[0xc1; 64]);
    bytes_field(&mut list, 5, &[0xd2; 4627]);
    varint_field(&mut list, 6, u64::from(RECORD_FORMAT));
    varint_field(&mut list, 9, floor);
    varint_field(&mut list, 10, u64::from(count));
    list
}

fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(u8::try_from(value & 0x7f).expect("seven bits") | 0x80);
        value >>= 7;
    }
    out.push(u8::try_from(value).expect("seven bits"));
}

/// A varint field; a default (0) is not written, as protobuf 3 encodes it.
fn varint_field(out: &mut Vec<u8>, number: u64, value: u64) {
    if value != 0 {
        varint(out, number << 3);
        varint(out, value);
    }
}

fn bytes_field(out: &mut Vec<u8>, number: u64, bytes: &[u8]) {
    varint(out, (number << 3) | 2);
    varint(out, u64::try_from(bytes.len()).expect("short"));
    out.extend_from_slice(bytes);
}

#[derive(Clone, Copy, Debug)]
enum Rule {
    FloorAboveVersion,
    TombstoneBelowFloor,
    AddedAtZero,
    AddedAtAboveVersion,
    CountWithoutFloor,
    FloorWithoutCount,
}

impl Rule {
    const ALL: [Self; 6] = [
        Self::FloorAboveVersion,
        Self::TombstoneBelowFloor,
        Self::AddedAtZero,
        Self::AddedAtAboveVersion,
        Self::CountWithoutFloor,
        Self::FloorWithoutCount,
    ];

    const fn error(self) -> RecordEncodingError {
        match self {
            Self::FloorAboveVersion => RecordEncodingError::FloorAboveVersion {
                floor: 11,
                version: 10,
            },
            Self::TombstoneBelowFloor => RecordEncodingError::TombstoneBelowFloor {
                added_at: 4,
                floor: 5,
            },
            Self::AddedAtZero => RecordEncodingError::AddedAtOutOfRange {
                added_at: 0,
                version: 10,
            },
            Self::AddedAtAboveVersion => RecordEncodingError::AddedAtOutOfRange {
                added_at: 11,
                version: 10,
            },
            Self::CountWithoutFloor => RecordEncodingError::CheckpointMismatch {
                floor: 0,
                compacted_count: 1,
            },
            Self::FloorWithoutCount => RecordEncodingError::CheckpointMismatch {
                floor: 5,
                compacted_count: 0,
            },
        }
    }
}

/// Spec §3.10.4 point 7.1 and §3.10.1 step 3: on every path that reads a
/// list (a contact's verify and stale step, the node's accept and stale step).
#[test]
fn a_broken_checkpoint_is_refused_before_any_key_check_hash_or_signature() {
    let timeline = Timeline::new();
    let keys = timeline.account.keys();
    let held = contact(&timeline.account, &[&timeline.v5]);
    let held_late = timeline.contact_at_v20();
    let join = node(&timeline.account, &[&timeline.v5]);
    let join_late = timeline.node_at_v20();
    for rule in Rule::ALL {
        let bytes = broken(&timeline.account, &timeline.k, rule);
        let expected = Err(RecordError::Encoding(rule.error()));
        let paths: [(&str, Result<(), RecordError>); 6] = [
            (
                "verify",
                counted(|| VerifiedDeviceList::verify(&bytes, keys, None).map(drop)),
            ),
            (
                "verify over v5",
                counted(|| VerifiedDeviceList::verify(&bytes, keys, Some(&held)).map(drop)),
            ),
            (
                "stale over v20",
                counted(|| {
                    VerifiedDeviceList::learn_from_stale(&bytes, keys, &held_late).map(drop)
                }),
            ),
            (
                "accept",
                counted(|| DeviceListJoin::accept(&bytes, keys, None).map(drop)),
            ),
            (
                "accept over v5",
                counted(|| DeviceListJoin::accept(&bytes, keys, Some(&join)).map(drop)),
            ),
            (
                "node stale over v20",
                counted(|| DeviceListJoin::learn_from_stale(&bytes, keys, &join_late).map(drop)),
            ),
        ];
        for (path, result) in paths {
            assert_eq!(result, expected, "{rule:?} on {path}");
        }
    }
}

/// `step` with its signature and key work counted: refused paths do none.
fn counted(step: impl FnOnce() -> Result<(), RecordError>) -> Result<(), RecordError> {
    work_count::reset();
    let result = step();
    assert_eq!(work_count::take(), NO_WORK, "work before the refusal");
    result
}

/// Spec §3.10.4 points 7.2 and 7.5 (last sentence): a verifier that holds a
/// list from before the checkpoint is updated by the checkpoint itself.
#[test]
fn a_floor_revokes_the_held_keys_it_omits_below_it() {
    let timeline = Timeline::new();
    let held = contact(&timeline.account, &[&timeline.v5]);
    let joined = timeline.join(&timeline.v20, &held);
    assert!(
        !is_active(joined.devices(), &timeline.k),
        "K is revoked by the floor"
    );
    assert!(joined.devices().revokes(&timeline.k, 1));
    assert_eq!(
        joined.devices().status(&timeline.k),
        None,
        "K is dropped below the floor"
    );
    assert!(is_active(joined.devices(), &timeline.l));
    assert!(is_active(joined.devices(), &timeline.m));
    assert_checkpoint(joined.devices(), 15, 1);

    let before = node(&timeline.account, &[&timeline.v5]);
    let after = node(&timeline.account, &[&timeline.v5, &timeline.v20]);
    assert_eq!(after.no_longer_active(&before), vec![(id(1), timeline.k)]);
    assert!(after.devices().revokes(&timeline.k, 1));
    assert_checkpoint(after.devices(), 15, 1);
}

/// The work of a stale step that finds nothing new (spec §3.10.4 points 6.2
/// and 6.7): the key form of each of the `entries` the received list carries,
/// and no hash and no signature.
fn decode_only(entries: u32) -> WorkCounts {
    WorkCounts {
        canonical_key_checks: entries,
        ..NO_WORK
    }
}

/// Spec §3.10.4 point 7.5, first bullet: a list from before the checkpoint
/// only teaches, and teaches nothing the floor already holds.
#[test]
fn a_rollback_to_a_list_before_the_checkpoint_revives_nothing() {
    let timeline = Timeline::new();
    let keys = timeline.account.keys();
    let held = timeline.contact_at_v20();
    let join = timeline.node_at_v20();
    assert_checkpoint(held.devices(), 15, 1);
    for old in [&timeline.v5, &timeline.v10] {
        work_count::reset();
        let outcome = VerifiedDeviceList::learn_from_stale(old, keys, &held).expect("genuine");
        assert_eq!(outcome, StaleListOutcome::NothingNew);
        assert_eq!(work_count::take(), decode_only(2), "contact");
        let outcome = DeviceListJoin::learn_from_stale(old, keys, &join).expect("genuine");
        assert_eq!(outcome, StaleOutcome::NothingNew);
        assert_eq!(work_count::take(), decode_only(2), "node");
    }
    assert!(!is_active(held.devices(), &timeline.k));
    assert!(held.devices().revokes(&timeline.k, 1));
    assert!(join.devices().revokes(&timeline.k, 1));
}

/// Spec §3.10.4 point 7.5, second and third bullets: a newer list with a
/// lower floor, or one that lists a compacted key again under its original
/// `added_at`, is a `CONFLICT` at a node; a contact's join keeps the key
/// revoked. A new listing at or above the floor is a new key (point 7.8).
#[test]
fn a_newer_list_with_a_lower_floor_or_a_relisted_compacted_key_revives_nothing() {
    let timeline = Timeline::new();
    let (k, l, m) = (timeline.k, timeline.l, timeline.m);
    let join = timeline.node_at_v20();
    let held = timeline.contact_at_v20();
    let lower_floor = list(
        &timeline.account,
        21,
        0,
        0,
        &[live(1, k, 1), live(2, l, 3), live(3, m, 16)],
    );
    let relisted = list(
        &timeline.account,
        21,
        15,
        1,
        &[live(1, k, 1), live(2, l, 3), live(3, m, 16)],
    );
    for (name, bytes) in [("lower floor", &lower_floor), ("relisted", &relisted)] {
        assert_eq!(
            timeline.accept(bytes, &join),
            AcceptOutcome::Conflict,
            "{name}"
        );
        let joined = timeline.join(bytes, &held);
        assert!(!is_active(joined.devices(), &k), "{name}: K stays revoked");
        assert!(joined.devices().revokes(&k, 1), "{name}");
        assert_checkpoint(joined.devices(), 15, 1);
    }

    let new_listing = list(
        &timeline.account,
        21,
        15,
        1,
        &[live(1, k, 21), live(2, l, 3), live(3, m, 16)],
    );
    match timeline.accept(&new_listing, &join) {
        AcceptOutcome::Accepted(accepted) => assert!(is_active(accepted.devices(), &k)),
        other => panic!("a new listing is refused: {other:?}"),
    }
    assert!(is_active(timeline.join(&new_listing, &held).devices(), &k));
}

/// Spec §3.10.4 point 7.5, second bullet: a list that omits a held tombstone
/// at or above its own floor drops it without a checkpoint.
#[test]
fn a_newer_list_that_drops_a_tombstone_without_a_checkpoint_is_refused() {
    let timeline = Timeline::new();
    let (l, m, t) = (timeline.l, timeline.m, device_auth_public_key());
    let account = &timeline.account;
    let with_t = list(
        account,
        20,
        15,
        1,
        &[live(2, l, 3), live(3, m, 16), tombstone(4, t, 17)],
    );
    let join = node(account, &[&timeline.v5, &with_t]);
    let held = contact(account, &[&timeline.v5, &with_t]);
    let dropped = list(account, 21, 15, 1, &[live(2, l, 3), live(3, m, 16)]);
    assert_eq!(timeline.accept(&dropped, &join), AcceptOutcome::Conflict);
    let joined = timeline.join(&dropped, &held);
    assert_eq!(
        joined.devices().status(&t),
        Some(DeviceStatus::Revoked(id(4)))
    );

    // The control: a floor above T's `added_at` covers the drop.
    let covered = list(account, 21, 18, 2, &[live(2, l, 3), live(3, m, 16)]);
    match timeline.accept(&covered, &join) {
        AcceptOutcome::Accepted(accepted) => {
            assert_eq!(accepted.devices().status(&t), None);
            assert!(accepted.devices().revokes(&t, 17));
        }
        other => panic!("a covered drop is refused: {other:?}"),
    }
}

/// A node's join as it reads back after a restart.
fn restarted(join: &DeviceListJoin, account: &Account) -> DeviceListJoin {
    DeviceListJoin::from_bytes(&join.to_bytes(), account.keys().account_id()).expect("reads back")
}

/// `outcome` must be an acceptance; the join it carries.
fn accepted(outcome: AcceptOutcome, what: &str) -> DeviceListJoin {
    assert!(
        matches!(outcome, AcceptOutcome::Accepted(_)),
        "{what} is refused: {outcome:?}"
    );
    let AcceptOutcome::Accepted(join) = outcome else {
        unreachable!("checked above")
    };
    join
}

/// Spec §3.10.4 point 7.5, second bullet, and §4.9.4: the floor, count and
/// omission checks compare a newer list with the list the node serves, so a
/// lesson from a `CONFLICT` list (a higher floor, a tombstone of a key the
/// served list never named) does not lock out a device that never saw that
/// list; the lesson's revocations stay in the join, across a restart.
#[test]
fn a_device_that_never_saw_a_conflict_list_is_accepted_after_its_lesson() {
    let account = Account::of(SEED_V1);
    let keys = account.keys();
    let (k, l, n) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let (revoked, revived, unseen) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let served = list(
        &account,
        18,
        0,
        0,
        &[
            live(1, k, 1),
            live(2, l, 3),
            tombstone(3, revoked, 4),
            tombstone(4, revived, 16),
        ],
    );
    let join = node(&account, &[&served]);
    // Fork A: relists `revived` (a revival) and revokes `unseen`, a key the
    // served list never named, under floor 15.
    let fork = list(
        &account,
        20,
        15,
        1,
        &[
            live(1, k, 1),
            live(2, l, 3),
            live(4, revived, 16),
            tombstone(5, unseen, 17),
        ],
    );
    let AcceptOutcome::ConflictLearned(learned) =
        DeviceListJoin::accept(&fork, keys, Some(&join)).expect("verifies")
    else {
        panic!("the CONFLICT list teaches `unseen` and its floor");
    };
    assert_checkpoint(learned.devices(), 15, 1);
    let learned = restarted(&learned, &account);

    // Device B signs over the served list and never saw the fork.
    let from_b = list(
        &account,
        19,
        0,
        0,
        &[
            live(1, k, 1),
            live(2, l, 3),
            tombstone(3, revoked, 4),
            tombstone(4, revived, 16),
            live(6, n, 19),
        ],
    );
    let after = accepted(
        DeviceListJoin::accept(&from_b, keys, Some(&learned)).expect("verifies"),
        "a list over the served one",
    );
    assert!(is_active(after.devices(), &n), "B's new device is listed");
    assert!(after.devices().revokes(&unseen, 17), "the lesson stays");
    assert!(after.devices().revokes(&revived, 16));
    assert!(after.devices().revokes(&revoked, 4));
    assert_checkpoint(after.devices(), 15, 1);
}

/// Spec §4.9.4, "Revocations that arrive below the floor", with point 7.5:
/// a tombstone learned from a stale list is not a tombstone of the served
/// list, so a newer list that omits it is accepted and the key stays revoked.
#[test]
fn a_device_that_never_saw_a_stale_list_is_accepted_after_its_lesson() {
    let account = Account::of(SEED_V1);
    let keys = account.keys();
    let (k, l, j, n) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let join = node(
        &account,
        &[&list(&account, 18, 0, 0, &[live(1, k, 1), live(2, l, 3)])],
    );
    let stale = list(
        &account,
        12,
        0,
        0,
        &[live(1, k, 1), live(2, l, 3), tombstone(3, j, 11)],
    );
    let StaleOutcome::Learned(learned) =
        DeviceListJoin::learn_from_stale(&stale, keys, &join).expect("genuine")
    else {
        panic!("the stale list teaches J");
    };
    let learned = restarted(&learned, &account);

    let from_b = list(
        &account,
        19,
        0,
        0,
        &[live(1, k, 1), live(2, l, 3), live(4, n, 19)],
    );
    let after = accepted(
        DeviceListJoin::accept(&from_b, keys, Some(&learned)).expect("verifies"),
        "a list that omits a learned tombstone",
    );
    assert!(is_active(after.devices(), &n));
    assert!(after.devices().revokes(&j, 11), "J stays revoked");
}

/// Spec §3.10.4 point 7.5, second bullet: after a lesson raised the join's
/// floor above the served floor, a newer list is still `CONFLICT` when its
/// floor is below the served floor or when it omits a tombstone of the served
/// list at or above its own floor, also one below the join's floor; at the
/// served floor and carrying every served tombstone it is accepted.
#[test]
fn the_rollback_checks_compare_with_the_served_list_after_a_lesson() {
    let account = Account::of(SEED_V1);
    let keys = account.keys();
    let (k, l, n) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let (omitted, revoked, revived) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    let served = list(
        &account,
        18,
        5,
        1,
        &[
            live(1, k, 1),
            live(2, l, 3),
            live(3, omitted, 6),
            tombstone(4, revoked, 8),
            tombstone(5, revived, 16),
        ],
    );
    let join = node(&account, &[&served]);
    // Fork A: relists `revived` and omits `omitted` under floor 15 (a new
    // implied revocation).
    let fork = list(
        &account,
        20,
        15,
        2,
        &[live(1, k, 1), live(2, l, 3), live(5, revived, 16)],
    );
    let AcceptOutcome::ConflictLearned(learned) =
        DeviceListJoin::accept(&fork, keys, Some(&join)).expect("verifies")
    else {
        panic!("the CONFLICT list teaches the revocation of `omitted`");
    };
    assert_checkpoint(learned.devices(), 15, 2);
    let learned = restarted(&learned, &account);
    let accept =
        |bytes: &[u8]| DeviceListJoin::accept(bytes, keys, Some(&learned)).expect("verifies");

    let below_served = list(
        &account,
        19,
        3,
        1,
        &[
            live(1, k, 1),
            live(2, l, 3),
            tombstone(4, revoked, 8),
            tombstone(5, revived, 16),
            live(6, n, 19),
        ],
    );
    assert_eq!(
        accept(&below_served),
        AcceptOutcome::Conflict,
        "floor below the served one"
    );
    let drops_served_tombstone = list(
        &account,
        19,
        5,
        1,
        &[
            live(1, k, 1),
            live(2, l, 3),
            tombstone(5, revived, 16),
            live(6, n, 19),
        ],
    );
    assert_eq!(
        accept(&drops_served_tombstone),
        AcceptOutcome::Conflict,
        "drops a served tombstone below the join's floor"
    );

    let at_served = list(
        &account,
        19,
        5,
        1,
        &[
            live(1, k, 1),
            live(2, l, 3),
            tombstone(4, revoked, 8),
            tombstone(5, revived, 16),
            live(6, n, 19),
        ],
    );
    let after = accepted(accept(&at_served), "a list at the served floor");
    assert!(is_active(after.devices(), &n));
    assert!(
        after.devices().revokes(&omitted, 6),
        "the lesson's revocation of `omitted` stays"
    );
    assert!(after.devices().revokes(&revoked, 8));
    assert_checkpoint(after.devices(), 15, 2);
}

/// Spec §3.10.4 points 7.3 and 7.5:
/// the join's count is the larger count, and a newer list with a lower
/// count is a `CONFLICT` at a node.
#[test]
fn the_join_keeps_the_larger_compacted_count_and_a_node_refuses_a_lower_one() {
    let timeline = Timeline::new();
    let (l, m) = (timeline.l, timeline.m);
    let account = &timeline.account;
    let at_three = list(account, 20, 15, 3, &[live(2, l, 3), live(3, m, 16)]);
    let join = node(account, &[&timeline.v5, &at_three]);
    let held = contact(account, &[&timeline.v5, &at_three]);
    let lower = list(account, 21, 15, 2, &[live(2, l, 3), live(3, m, 16)]);
    assert_eq!(timeline.accept(&lower, &join), AcceptOutcome::Conflict);
    assert_checkpoint(timeline.join(&lower, &held).devices(), 15, 3);

    let higher = list(account, 21, 15, 5, &[live(2, l, 3), live(3, m, 16)]);
    match timeline.accept(&higher, &join) {
        AcceptOutcome::Accepted(accepted) => assert_checkpoint(accepted.devices(), 15, 5),
        other => panic!("a higher count is refused: {other:?}"),
    }
    assert_checkpoint(timeline.join(&higher, &held).devices(), 15, 5);
}

/// Spec §3.10.4 point 7.6: a stale list teaches the revocations its floor
/// implies, takes the larger floor and count, and adds no listed key; the
/// replay is nothing new at no cost. Both orders give the same revocations.
#[test]
fn the_stale_step_learns_the_revocations_a_floor_implies() {
    let timeline = Timeline::new();
    let (k, l, m) = (timeline.k, timeline.l, timeline.m);
    let account = &timeline.account;
    let keys = account.keys();
    let high = list(account, 30, 0, 0, &[live(1, k, 1), live(2, l, 3)]);
    let low = list(account, 25, 15, 1, &[live(2, l, 3), live(3, m, 16)]);

    let held = contact(account, &[&high]);
    let StaleListOutcome::Learned(learned) =
        VerifiedDeviceList::learn_from_stale(&low, keys, &held).expect("genuine")
    else {
        panic!("the implied revocation of K is not learned");
    };
    assert_eq!(learned.version(), 30);
    assert!(!is_active(learned.devices(), &k));
    assert!(learned.devices().revokes(&k, 1));
    assert_eq!(learned.devices().status(&m), None, "no listed key is taken");
    assert_checkpoint(learned.devices(), 15, 1);
    work_count::reset();
    let replay = VerifiedDeviceList::learn_from_stale(&low, keys, &learned).expect("genuine");
    assert_eq!(replay, StaleListOutcome::NothingNew);
    assert_eq!(work_count::take(), decode_only(2), "replay");

    let other_order = contact(account, &[&low, &high]);
    assert!(other_order.devices().revokes(&k, 1));
    assert!(!is_active(other_order.devices(), &k));
    assert_checkpoint(other_order.devices(), 15, 1);

    let join = node(account, &[&high]);
    let StaleOutcome::Learned(node_learned) =
        DeviceListJoin::learn_from_stale(&low, keys, &join).expect("genuine")
    else {
        panic!("the node does not learn the implied revocation of K");
    };
    assert_eq!(node_learned.no_longer_active(&join), vec![(id(1), k)]);
    assert_checkpoint(node_learned.devices(), 15, 1);
}

/// Spec §3.10.4 points 7.4 and 7.8: the floor is the base version, so a key
/// a concurrent fork added at the base or above survives; a key added on an
/// unseen fork below the floor arrives revoked (availability, fail closed).
#[test]
fn a_key_added_below_the_floor_on_an_unseen_fork_arrives_revoked() {
    let account = Account::of(SEED_V1);
    let (k, t) = (device_auth_public_key(), device_auth_public_key());
    let (fork_g, fork_f, added_n) = (
        device_auth_public_key(),
        device_auth_public_key(),
        device_auth_public_key(),
    );
    // The compacting device's base is v10 (K listed, T revoked); it drops T
    // under floor 10 and adds N at v12.
    let compacted = list(&account, 12, 10, 1, &[live(1, k, 1), live(6, added_n, 12)]);

    let unseen_fork = list(&account, 8, 0, 0, &[live(1, k, 1), live(5, fork_g, 8)]);
    let joined = VerifiedDeviceList::verify(
        &compacted,
        account.keys(),
        Some(&contact(&account, &[&unseen_fork])),
    )
    .expect("joins");
    assert!(
        !is_active(joined.devices(), &fork_g),
        "G below the floor arrives revoked"
    );
    assert!(joined.devices().revokes(&fork_g, 8));
    assert!(is_active(joined.devices(), &k));
    assert!(is_active(joined.devices(), &added_n));

    let concurrent_fork = list(
        &account,
        11,
        0,
        0,
        &[live(1, k, 1), tombstone(4, t, 3), live(7, fork_f, 11)],
    );
    let joined = VerifiedDeviceList::verify(
        &compacted,
        account.keys(),
        Some(&contact(&account, &[&concurrent_fork])),
    )
    .expect("joins");
    assert!(
        is_active(joined.devices(), &fork_f),
        "F at the base or above survives"
    );
    assert_eq!(
        joined.devices().status(&t),
        None,
        "T is dropped below the floor"
    );
    assert!(joined.devices().revokes(&t, 3));
    assert_checkpoint(joined.devices(), 10, 1);
}

/// Spec §4.9.4, "Stored": the node's join carries the checkpoint in stored
/// layout `0x02`; layout `0x01` is corruption.
#[test]
fn the_stored_join_carries_the_checkpoint_and_refuses_the_old_layout() {
    let timeline = Timeline::new();
    let join = timeline.node_at_v20();
    let account_id = timeline.account.keys().account_id();
    let bytes = join.to_bytes();
    assert_eq!(bytes.first(), Some(&0x02), "stored layout");
    let restored = DeviceListJoin::from_bytes(&bytes, account_id).expect("reads back");
    assert_eq!(restored, join);
    assert_checkpoint(restored.devices(), 15, 1);
    assert_eq!(restored.devices().added_at(&timeline.m), Some(16));
    assert_eq!(restored.devices().added_at(&timeline.l), Some(3));

    let mut old = bytes;
    old[0] = 0x01;
    assert_eq!(
        DeviceListJoin::from_bytes(&old, account_id),
        Err(RecordError::InvalidJoinState)
    );
}

/// The pool of the semilattice property: six keys, each with one `added_at`
/// (lists agree on it, as every honest list does), and six lists over them
/// with floors 0, 2, 5 and 8.
struct Pool {
    keys: [DeviceAuthPublicKey; 6],
    sets: Vec<(u64, u32, DeviceSet)>,
}

const ADDED_AT: [u64; 6] = [1, 2, 4, 6, 8, 9];

static POOL: LazyLock<Pool> = LazyLock::new(|| {
    let account = Account::of(SEED_V1);
    let keys: [DeviceAuthPublicKey; 6] = std::array::from_fn(|_| device_auth_public_key());
    let item = |index: usize, revoked: bool| Item {
        id: u8::try_from(index + 1).expect("small"),
        key: keys[index],
        revoked,
        added_at: ADDED_AT[index],
    };
    let shapes: [(u64, u64, u32, Vec<Item>); 6] = [
        (3, 0, 0, vec![item(0, false), item(1, true)]),
        (5, 0, 0, vec![item(0, true), item(1, true), item(2, false)]),
        (7, 5, 2, vec![item(2, false), item(3, true)]),
        (9, 8, 3, vec![item(4, false), item(5, false)]),
        (9, 0, 0, vec![item(0, false), item(4, false), item(5, true)]),
        (6, 2, 1, vec![item(2, false), item(3, false)]),
    ];
    let sets = shapes
        .iter()
        .map(|(version, floor, count, items)| {
            let bytes = list(&account, *version, *floor, *count, items);
            let verified =
                VerifiedDeviceList::verify(&bytes, account.keys(), None).expect("verifies");
            (*floor, *count, verified.devices().clone())
        })
        .collect();
    Pool { keys, sets }
});

#[test]
fn every_list_of_the_pool_carries_its_checkpoint() {
    for (floor, count, set) in &POOL.sets {
        assert_checkpoint(set, *floor, *count);
    }
}

proptest! {
    // No regression files in the source tree; the lists are signed once.
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Spec §3.10.4 point 7.3: over lists that agree on each key's `added_at`
    /// the join is commutative, associative and idempotent, its floor and
    /// count are the larger ones, a key is revoked exactly when a side
    /// revokes it, and no tombstone stays below the floor.
    #[test]
    fn the_join_with_floors_is_a_semilattice(a in 0..6_usize, b in 0..6_usize, c in 0..6_usize) {
        let pool = &*POOL;
        let (a, b, c) = (&pool.sets[a].2, &pool.sets[b].2, &pool.sets[c].2);
        let ab = a.merge(b).expect("room");
        prop_assert_eq!(&ab, &b.merge(a).expect("room"));
        prop_assert_eq!(ab.merge(c).expect("room"), a.merge(&b.merge(c).expect("room")).expect("room"));
        prop_assert_eq!(&a.merge(a).expect("room"), a);
        prop_assert_eq!(ab.floor(), a.floor().max(b.floor()));
        prop_assert_eq!(ab.compacted_count(), a.compacted_count().max(b.compacted_count()));
        for (key, added_at) in pool.keys.iter().zip(ADDED_AT) {
            prop_assert_eq!(
                ab.revokes(key, added_at),
                a.revokes(key, added_at) || b.revokes(key, added_at)
            );
            if matches!(ab.status(key), Some(DeviceStatus::Revoked(_))) {
                prop_assert!(added_at >= ab.floor(), "a tombstone below the floor");
            }
            if ab.status(key).is_some() {
                prop_assert_eq!(ab.added_at(key), Some(added_at));
            }
        }
    }
}
