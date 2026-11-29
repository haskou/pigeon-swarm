// SPDX-License-Identifier: AGPL-3.0-only
//! The node's join of `DeviceList`s (ADR 0014 section 2.4) and its stored
//! state, with real dual-signed lists and real device keys.

use super::*;
use crate::device_auth::DeviceAuthKey;
use crate::test_directory::{SEED_V1, SEED_V2, TestAccount, device, public, set_of};

/// The node's accepting step, so a planted-bug control can swap it.
pub(super) type Acceptor =
    fn(&[u8], &AccountKeys, Option<&DeviceListJoin>) -> Result<AcceptOutcome, RecordError>;

/// The join of an accepted list; a record error stays an error, and a refusal
/// as `CONFLICT` panics (a test that expects one asks [`Fixture::is_conflict`]).
pub(super) fn accepted(
    outcome: Result<AcceptOutcome, RecordError>,
) -> Result<DeviceListJoin, RecordError> {
    match outcome? {
        AcceptOutcome::Accepted(join) => Ok(join),
        refused @ (AcceptOutcome::Conflict | AcceptOutcome::ConflictLearned(_)) => {
            panic!("expected an accepted list, got {refused:?}")
        }
    }
}

pub(super) struct Fixture {
    pub(super) alice: TestAccount,
    pub(super) first: DeviceAuthKey,
    pub(super) second: DeviceAuthKey,
}

impl Fixture {
    pub(super) fn new() -> Self {
        Self {
            alice: TestAccount::of(SEED_V1),
            first: DeviceAuthKey::generate_for_tests().expect("random"),
            second: DeviceAuthKey::generate_for_tests().expect("random"),
        }
    }

    /// The node's answer for a list signed by Alice.
    pub(super) fn outcome(
        &self,
        version: u64,
        devices: &DeviceSet,
        current: Option<&DeviceListJoin>,
    ) -> Result<AcceptOutcome, RecordError> {
        DeviceListJoin::accept(
            &self.alice.device_list(version, devices),
            &self.alice.keys(),
            current,
        )
    }

    /// The join of an accepted list; a list refused as `CONFLICT` panics, whether
    /// or not it taught tombstones (the tests of `conflict_tests` look at the
    /// outcome itself).
    pub(super) fn accept(
        &self,
        version: u64,
        devices: &DeviceSet,
        current: Option<&DeviceListJoin>,
    ) -> Result<DeviceListJoin, RecordError> {
        accepted(self.outcome(version, devices, current))
    }

    /// Whether the node refuses the list as `CONFLICT`, whether or not it taught
    /// tombstones.
    pub(super) fn is_conflict(
        &self,
        version: u64,
        devices: &DeviceSet,
        current: Option<&DeviceListJoin>,
    ) -> bool {
        matches!(
            self.outcome(version, devices, current),
            Ok(AcceptOutcome::Conflict | AcceptOutcome::ConflictLearned(_))
        )
    }

    /// Devices 1 and 2 listed.
    pub(super) fn both(&self) -> DeviceSet {
        set_of(&[(1, &self.first), (2, &self.second)])
    }

    /// Devices 1 and 2 listed, then device 2 revoked.
    pub(super) fn second_revoked(&self) -> DeviceSet {
        let mut devices = self.both();
        devices.revoke(&public(&self.second)).expect("revoked");
        devices
    }
}

#[test]
fn the_first_list_is_the_join_and_names_the_active_writers() {
    let fixture = Fixture::new();
    let join = fixture.accept(1, &fixture.both(), None).expect("accepted");
    assert_eq!(join.version(), 1);
    assert_eq!(join.account_id(), fixture.alice.keys().account_id());
    let writer = join.active_device(device(2)).expect("active");
    assert_eq!(writer.key(), &public(&fixture.second));
    assert_eq!(join.active_device(device(3)), None);
}

#[test]
fn a_higher_list_that_lists_a_key_the_join_revoked_is_refused_and_the_merge_is_accepted() {
    // ADR 0014 section 2.13 "Revival": v4 revokes the key, v6 (an owner device
    // that did not see v4) lists it again.
    let fixture = Fixture::new();
    let v4 = fixture
        .accept(4, &fixture.second_revoked(), None)
        .expect("v4");
    assert!(fixture.is_conflict(6, &fixture.both(), Some(&v4)));
    assert_eq!(v4.active_device(device(2)), None, "never an active writer");
    // The publisher merges and publishes v7: accepted, still revoked.
    let v7 = fixture
        .accept(7, &fixture.second_revoked(), Some(&v4))
        .expect("v7");
    assert_eq!(v7.version(), 7);
    assert_eq!(v7.active_device(device(2)), None);
    assert!(v7.active_device(device(1)).is_some());
}

/// Spec §4.9.4: a higher list that omits a tombstone of the join with no
/// floor that covers it drops the tombstone without a checkpoint.
#[test]
fn a_higher_list_that_omits_a_revoked_key_without_a_floor_is_a_conflict() {
    let fixture = Fixture::new();
    let v1 = fixture
        .accept(1, &fixture.second_revoked(), None)
        .expect("v1");
    let only_first = set_of(&[(1, &fixture.first)]);
    assert!(fixture.is_conflict(2, &only_first, Some(&v1)));
    assert_eq!(
        v1.devices().revoked(),
        vec![public(&fixture.second)],
        "the join keeps the tombstone"
    );
}

#[test]
fn a_revocation_in_a_higher_list_ends_the_writer_and_names_it_for_the_purge() {
    let fixture = Fixture::new();
    let v1 = fixture.accept(1, &fixture.both(), None).expect("v1");
    let v2 = fixture
        .accept(2, &fixture.second_revoked(), Some(&v1))
        .expect("v2");
    assert_eq!(v2.active_device(device(2)), None);
    assert_eq!(
        v2.no_longer_active(&v1),
        vec![(device(2), public(&fixture.second))]
    );
    assert_eq!(v1.no_longer_active(&v1), Vec::new());
}

#[test]
fn a_reused_id_names_its_old_holder_for_the_purge() {
    let fixture = Fixture::new();
    let third = DeviceAuthKey::generate_for_tests().expect("random");
    let v1 = fixture.accept(1, &fixture.both(), None).expect("v1");
    let mut reused = fixture.second_revoked();
    reused.add(device(2), public(&third)).expect("id reused");
    let v2 = fixture.accept(2, &reused, Some(&v1)).expect("v2");
    assert_eq!(
        v2.active_device(device(2)).expect("active").key(),
        &public(&third)
    );
    assert_eq!(
        v2.no_longer_active(&v1),
        vec![(device(2), public(&fixture.second))]
    );
}

#[test]
fn an_equal_or_lower_version_is_refused() {
    let fixture = Fixture::new();
    let v3 = fixture.accept(3, &fixture.both(), None).expect("v3");
    for version in [1, 3] {
        assert_eq!(
            fixture.accept(version, &fixture.both(), Some(&v3)),
            Err(RecordError::NotNewer {
                received: version,
                known: 3
            })
        );
    }
}

#[test]
fn a_list_checked_against_another_accounts_join_is_refused() {
    let fixture = Fixture::new();
    let bob = TestAccount::of(SEED_V2);
    let bobs = accepted(DeviceListJoin::accept(
        &bob.device_list(1, &fixture.both()),
        &bob.keys(),
        None,
    ))
    .expect("bob");
    assert_eq!(
        fixture.accept(2, &fixture.both(), Some(&bobs)),
        Err(RecordError::WrongAccount)
    );
}

#[test]
fn a_list_with_a_bad_signature_is_refused() {
    let fixture = Fixture::new();
    let mut bytes = fixture.alice.device_list(1, &fixture.both());
    // The last byte of the ML-DSA-87 signature, before the two bytes of the
    // `format` field.
    let last = bytes.len() - 3;
    bytes[last] ^= 1;
    assert_eq!(
        DeviceListJoin::accept(&bytes, &fixture.alice.keys(), None),
        Err(RecordError::InvalidSignature)
    );
}

// Stored state.

fn stored(fixture: &Fixture) -> (DeviceListJoin, Vec<u8>) {
    let v1 = fixture.accept(1, &fixture.both(), None).expect("v1");
    let v2 = fixture
        .accept(9, &fixture.second_revoked(), Some(&v1))
        .expect("v2");
    let bytes = v2.to_bytes();
    (v2, bytes)
}

#[test]
fn the_stored_state_reads_back_to_the_same_join() {
    let fixture = Fixture::new();
    let (join, bytes) = stored(&fixture);
    assert_eq!(bytes.len(), HEADER_BYTES + 2 * ENTRY_BYTES);
    let again = DeviceListJoin::from_bytes(&bytes, fixture.alice.keys().account_id()).expect("ok");
    assert_eq!(again, join);
    assert_eq!(again.to_bytes(), bytes);
    // The read-back join keeps refusing the revival.
    assert!(fixture.is_conflict(10, &fixture.both(), Some(&again)));
}

#[test]
fn an_empty_join_round_trips() {
    let fixture = Fixture::new();
    let join = fixture.accept(1, &DeviceSet::new(), None).expect("v1");
    let bytes = join.to_bytes();
    assert_eq!(bytes.len(), HEADER_BYTES);
    assert_eq!(
        DeviceListJoin::from_bytes(&bytes, fixture.alice.keys().account_id()),
        Ok(join)
    );
}

#[test]
fn damaged_stored_state_is_refused() {
    let fixture = Fixture::new();
    let (_, bytes) = stored(&fixture);
    let account = *fixture.alice.keys().account_id();
    let first_entry = HEADER_BYTES;
    let second_entry = HEADER_BYTES + ENTRY_BYTES;
    let entry = |bytes: &[u8], at: usize| bytes[at..at + ENTRY_BYTES].to_vec();

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    cases.push(("empty", Vec::new()));
    cases.push(("truncated", bytes[..bytes.len() - 1].to_vec()));
    let mut trailing = bytes.clone();
    trailing.push(0);
    cases.push(("trailing byte", trailing));
    let mut format = bytes.clone();
    format[0] = 0x01;
    cases.push(("format byte of the layout without the checkpoint", format));
    let mut count = bytes.clone();
    count[HEADER_BYTES - 1] = 3;
    cases.push(("count larger than the entries", count));
    let swapped = [
        &bytes[..first_entry],
        entry(&bytes, second_entry).as_slice(),
        entry(&bytes, first_entry).as_slice(),
    ]
    .concat();
    cases.push(("entries out of order", swapped));
    let duplicate = [
        &bytes[..first_entry],
        entry(&bytes, first_entry).as_slice(),
        entry(&bytes, first_entry).as_slice(),
    ]
    .concat();
    cases.push(("duplicate entry", duplicate));
    let device_id_at = first_entry + DEVICE_AUTH_PUBLIC_KEY_BYTES;
    let added_at_low_byte = first_entry + ENTRY_BYTES - 1;
    for (name, at, value) in [
        ("state 0", device_id_at + 1, 0x00),
        ("state 4", device_id_at + 1, 0x04),
        ("device id 0", device_id_at, 0),
        ("device id 128", device_id_at, 128),
        ("key type byte", first_entry, 0x06),
        ("added_at 0", added_at_low_byte, 0),
    ] {
        let mut changed = bytes.clone();
        changed[at] = value;
        cases.push((name, changed));
    }
    let mut not_canonical = bytes.clone();
    not_canonical[first_entry + DEVICE_AUTH_PUBLIC_KEY_BYTES - 1] |= 0x80;
    cases.push(("key bit 255", not_canonical));
    for (name, input) in cases {
        assert_eq!(
            DeviceListJoin::from_bytes(&input, &account),
            Err(RecordError::InvalidJoinState),
            "{name}"
        );
    }
    let bob = *TestAccount::of(SEED_V2).keys().account_id();
    assert_eq!(
        DeviceListJoin::from_bytes(&bytes, &bob),
        Err(RecordError::InvalidJoinState),
        "another account's state"
    );
}

/// The stored join of [`stored`] with the offsets of its two entries: the
/// checkpoint is `u64 floor` at 41..49 and `u32 compacted_count` at 49..53,
/// the served view `u64 served_floor` at 53..61 and `u32
/// served_compacted_count` at 61..65. The version is 9; both entries were
/// first listed at 1, and one is the served list's tombstone.
struct StoredEntries {
    bytes: Vec<u8>,
    account: AccountId,
    tombstone_at: usize,
    listed_at: usize,
}

impl StoredEntries {
    fn new() -> Self {
        let fixture = Fixture::new();
        let (_, bytes) = stored(&fixture);
        let account = *fixture.alice.keys().account_id();
        let (first, second) = (HEADER_BYTES, HEADER_BYTES + ENTRY_BYTES);
        let tombstone_at = [first, second]
            .into_iter()
            .find(|at| bytes[state_of(*at)] == 0x02)
            .expect("the served tombstone");
        Self {
            bytes,
            account,
            tombstone_at,
            listed_at: first + second - tombstone_at,
        }
    }

    /// The bytes with each `(offset, value)` written.
    fn with(&self, writes: &[(usize, u8)]) -> Vec<u8> {
        let mut edited = self.bytes.clone();
        for &(at, value) in writes {
            edited[at] = value;
        }
        edited
    }
}

/// The offset of the state byte of the entry at `at`.
const fn state_of(at: usize) -> usize {
    at + DEVICE_AUTH_PUBLIC_KEY_BYTES + 1
}

/// The offset of the low byte of the `added_at` of the entry at `at`.
const fn added_at_low(at: usize) -> usize {
    at + ENTRY_BYTES - 1
}

/// Spec §4.9.4 and §3.10.4 point 7.1: each checkpoint and served-view rule of
/// the stored join is refused alone.
#[test]
fn each_stored_checkpoint_and_served_view_rule_is_refused_alone() {
    let stored = StoredEntries::new();
    let (tombstone_at, listed_at) = (stored.tombstone_at, stored.listed_at);
    for (name, changes) in [
        ("a floor with no compacted count", vec![(48, 1)]),
        ("a compacted count with no floor", vec![(52, 1)]),
        (
            "a served floor with no served count",
            vec![(48, 1), (52, 1), (60, 1)],
        ),
        (
            "a served count with no served floor",
            vec![(48, 1), (52, 1), (64, 1)],
        ),
        (
            "a served floor above the join's floor",
            vec![(60, 1), (64, 1)],
        ),
        (
            "a served floor above the version",
            vec![
                (48, 20),
                (52, 1),
                (60, 10),
                (64, 1),
                (state_of(tombstone_at), 0x03),
                (added_at_low(tombstone_at), 20),
            ],
        ),
        (
            "a served count above the join's count",
            vec![(48, 1), (52, 1), (60, 1), (64, 2)],
        ),
        (
            "a served tombstone below the served floor",
            vec![(48, 5), (52, 1), (60, 5), (64, 1)],
        ),
        (
            "a lesson's tombstone below the floor",
            vec![(48, 5), (52, 1), (state_of(tombstone_at), 0x03)],
        ),
        (
            "a listed added_at above the version",
            vec![(added_at_low(listed_at), 10)],
        ),
        // `added_at` 0 in the join alone, and in the served view alone (a
        // served tombstone below the join's floor), so neither half of the
        // canonical check stands in for the other.
        ("a listed added_at of 0", vec![(added_at_low(listed_at), 0)]),
        (
            "a served-only tombstone's added_at of 0",
            vec![(48, 5), (52, 1), (added_at_low(tombstone_at), 0)],
        ),
        (
            "a served tombstone's added_at above the version",
            vec![(added_at_low(tombstone_at), 10)],
        ),
    ] {
        assert_eq!(
            DeviceListJoin::from_bytes(&stored.with(&changes), &stored.account),
            Err(RecordError::InvalidJoinState),
            "{name}"
        );
    }
}

/// The positive twins of the rules above, each bound at its edge, read back
/// to the same bytes; `in_join` says whether the served tombstone is in the
/// join too (at or above the join's floor) or in the served view only (below
/// it, the floor revokes it).
#[test]
fn each_stored_bound_reads_back_at_its_edge() {
    let stored = StoredEntries::new();
    let (tombstone_at, listed_at, bytes) = (stored.tombstone_at, stored.listed_at, &stored.bytes);
    let tombstone = DeviceAuthPublicKey::from_serialized(
        &bytes[tombstone_at..tombstone_at + DEVICE_AUTH_PUBLIC_KEY_BYTES],
    )
    .expect("a stored key");
    for (name, changes, in_join) in [
        (
            "a served tombstone below the join's floor",
            vec![(48, 5), (52, 1)],
            false,
        ),
        (
            "a served tombstone at the served and the join's floor",
            vec![(48, 1), (52, 1), (60, 1), (64, 1)],
            true,
        ),
        (
            "a join floor above the version",
            vec![(48, 20), (52, 1), (60, 1), (64, 1)],
            false,
        ),
        (
            "a served floor at the version",
            vec![
                (48, 9),
                (52, 1),
                (60, 9),
                (64, 1),
                (added_at_low(tombstone_at), 9),
            ],
            true,
        ),
        (
            "added_at at the version",
            vec![
                (added_at_low(listed_at), 9),
                (added_at_low(tombstone_at), 9),
            ],
            true,
        ),
        (
            "a lesson's tombstone at the floor",
            vec![
                (48, 5),
                (52, 1),
                (state_of(tombstone_at), 0x03),
                (added_at_low(tombstone_at), 5),
            ],
            true,
        ),
        (
            "a lesson's added_at above the version",
            vec![
                (state_of(tombstone_at), 0x03),
                (added_at_low(tombstone_at), 10),
            ],
            true,
        ),
    ] {
        let input = stored.with(&changes);
        let join = DeviceListJoin::from_bytes(&input, &stored.account).expect(name);
        assert_eq!(join.to_bytes(), input, "{name}: one encoding");
        assert_eq!(
            join.devices().status(&tombstone).is_some(),
            in_join,
            "{name}: the tombstone in the join"
        );
        assert!(join.devices().revokes(&tombstone, 1) || in_join, "{name}");
    }
}

#[test]
fn a_count_over_the_cap_is_refused_before_the_entries_are_read() {
    let fixture = Fixture::new();
    let (_, bytes) = stored(&fixture);
    let mut header = bytes[..HEADER_BYTES].to_vec();
    let over = u16::try_from(MAX_DEVICE_ENTRIES + 1).expect("fits");
    header[HEADER_BYTES - 2..].copy_from_slice(&over.to_be_bytes());
    let mut input = header;
    input.resize(HEADER_BYTES + (MAX_DEVICE_ENTRIES + 1) * ENTRY_BYTES, 0);
    assert_eq!(
        DeviceListJoin::from_bytes(&input, fixture.alice.keys().account_id()),
        Err(RecordError::InvalidJoinState)
    );
}

/// A stored join and its bytes, for the tests that read state back with the account's raw bytes.
fn stored_state(fixture: &Fixture) -> (DeviceListJoin, Vec<u8>) {
    let join = fixture
        .accept(3, &fixture.second_revoked(), None)
        .expect("accepted");
    let bytes = join.to_bytes();
    (join, bytes)
}

#[test]
fn a_join_read_for_raw_account_bytes_is_the_join_read_for_the_account() {
    let fixture = Fixture::new();
    let (join, bytes) = stored_state(&fixture);
    let account = *fixture.alice.keys().account_id();
    let read = DeviceListJoin::from_stored_for_account(&bytes, account.as_bytes()).expect("reads");
    assert_eq!(read, join);
    assert_eq!(
        read,
        DeviceListJoin::from_bytes(&bytes, &account).expect("reads")
    );
    assert_eq!(read.account_id(), &account);
    assert_eq!(read.to_bytes(), bytes);
}

#[test]
fn a_join_read_for_the_raw_bytes_of_another_account_is_refused() {
    let fixture = Fixture::new();
    let (_, bytes) = stored_state(&fixture);
    let other = *TestAccount::of(SEED_V2).keys().account_id();
    assert_eq!(
        DeviceListJoin::from_stored_for_account(&bytes, other.as_bytes()),
        Err(RecordError::InvalidJoinState)
    );
}

#[test]
fn a_damaged_state_read_for_raw_account_bytes_is_refused() {
    let fixture = Fixture::new();
    let (_, bytes) = stored_state(&fixture);
    let account = *fixture.alice.keys().account_id();
    let mut wrong_format = bytes.clone();
    wrong_format[0] ^= 1;
    for (case, damaged) in [
        ("format", wrong_format.as_slice()),
        ("truncated", &bytes[..bytes.len() - 1]),
        ("empty", &[]),
    ] {
        assert_eq!(
            DeviceListJoin::from_stored_for_account(damaged, account.as_bytes()),
            Err(RecordError::InvalidJoinState),
            "{case}"
        );
    }
}

#[test]
fn reading_a_join_for_raw_account_bytes_verifies_and_hashes_nothing() {
    use crate::work_count;

    let fixture = Fixture::new();
    let (_, bytes) = stored_state(&fixture);
    let account = *fixture.alice.keys().account_id();
    work_count::reset();
    let read = DeviceListJoin::from_stored_for_account(&bytes, account.as_bytes()).expect("reads");
    let active = read.active_device(device(1));
    let counts = work_count::take();
    assert_eq!(counts.classical_signature_checks, 0);
    assert_eq!(counts.post_quantum_signature_checks, 0);
    assert_eq!(counts.hashed_bytes, 0);
    let active = active.expect("device 1 is active");
    assert_eq!(active.account_id(), &account);
    assert_eq!(active.key(), &public(&fixture.first));
}
