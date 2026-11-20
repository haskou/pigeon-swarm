// SPDX-License-Identifier: AGPL-3.0-only
//! The calls that read and write the record in a transaction, on a real
//! `SQLCipher` file with a real key, a scripted time and a scripted draw: what a
//! failure leaves behind, and what survives a restart.

use std::cell::Cell;
use std::path::PathBuf;

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::database_key::{WrappedDatabaseKey, open_database_key};
use pigeon_proto::identity_records::{MAX_DEVICE_ENTRIES, MAX_NETWORKS, NetworkId};

use super::{key, network, set_of, sorted_keys};
use crate::database::Database;
use crate::error::{OwnDeviceError, StoreError};
use crate::rotation_mark::Round;
use crate::rotation_mark::{
    DueRound, complete, complete_in, due_in, join_in, load, record_rotation_in, unfinished,
};
use crate::test_fixture::real_keys;

/// The maximum of the setting, in whole seconds (spec section 4.5.7).
const MAXIMUM: u64 = 172_800;

/// A profile database on disk with its keys, so it can be reopened.
struct Profile {
    _directory: tempfile::TempDir,
    path: PathBuf,
    root_key: RootKey,
    wrapped: WrappedDatabaseKey,
    database: Database,
}

impl Profile {
    fn new() -> Self {
        let (root_key, database_key, wrapped) = real_keys("rotation schedule test password");
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let database = Database::create(&path, &database_key).unwrap();
        Self {
            _directory: directory,
            path,
            root_key,
            wrapped,
            database,
        }
    }

    /// Closes and reopens the database the way a restart does.
    fn restart(&mut self) {
        let key = open_database_key(&self.root_key, &self.wrapped).unwrap();
        self.database = Database::open(&self.path, &key).unwrap();
    }

    /// One `join_in` in its own transaction; the draw answers `deadline` for
    /// every mailbox and counts its calls. Returns the outcome and the calls.
    fn join(
        &self,
        revoked: &[DeviceAuthPublicKey],
        mailboxes: &[NetworkId],
        (now, deadline): (u64, u64),
    ) -> (Result<bool, StoreError>, usize) {
        let draws = Cell::new(0);
        let outcome = self.database.transaction(|transaction| {
            join_in(transaction, (revoked, mailboxes), (now, MAXIMUM), |_| {
                draws.set(draws.get() + 1);
                Ok::<_, StoreError>(deadline)
            })
        });
        (outcome, draws.get())
    }

    /// One `record_rotation_in` in its own transaction.
    fn link(&self, round: &DueRound, version: u64) -> Result<(), StoreError> {
        self.database
            .transaction(|transaction| record_rotation_in(transaction, round, version))
    }

    /// The links of the due rounds at `now`, in order.
    fn links(&self, mailboxes: &[NetworkId], now: u64) -> Vec<Option<u64>> {
        self.due(mailboxes, now)
            .iter()
            .map(DueRound::rotated_version)
            .collect()
    }

    /// The link of the first round the stored mark holds for `network`.
    fn stored_link(&self, network: &NetworkId) -> Option<u64> {
        load(&self.database)
            .unwrap()
            .and_then(|mark| {
                mark.mailbox(network)
                    .and_then(|schedule| schedule.rounds().first().map(Round::rotated_version))
            })
            .flatten()
    }

    fn due(&self, mailboxes: &[NetworkId], now: u64) -> Vec<DueRound> {
        self.database
            .transaction(|transaction| due_in(transaction, mailboxes, (now, MAXIMUM)))
            .unwrap()
    }
}

#[test]
fn nothing_is_stored_until_a_revocation_joins() {
    let profile = Profile::new();
    assert_eq!(load(&profile.database).unwrap(), None);
    assert_eq!(profile.due(&[network(b"public")], 1_000).len(), 0);
}

#[test]
fn a_joined_revocation_is_stored_with_a_deadline_per_mailbox_and_survives_a_restart() {
    let mut profile = Profile::new();
    let (revoked, mailboxes) = (key(), [network(b"private"), network(b"public")]);
    let (outcome, draws) = profile.join(&[revoked], &mailboxes, (1_000, 9_000));
    assert_eq!((outcome, draws), (Ok(true), 2), "one draw per mailbox");
    profile.restart();
    let mark = load(&profile.database).unwrap().unwrap();
    for mailbox in &mailboxes {
        let rounds = mark.mailbox(mailbox).unwrap().rounds();
        assert_eq!(rounds.len(), 1);
        assert_eq!(
            (rounds[0].written_at(), rounds[0].deadline()),
            (1_000, 9_000)
        );
        assert!(!rounds[0].is_sealed());
        assert_eq!(rounds[0].keys().collect::<Vec<_>>(), vec![&revoked]);
    }
}

#[test]
fn a_revocation_learned_before_the_deadline_joins_the_stored_round_with_no_new_draw() {
    let profile = Profile::new();
    let (first, second) = (key(), key());
    let mailboxes = [network(b"public")];
    profile
        .join(&[first], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let (outcome, draws) = profile.join(&[second], &mailboxes, (2_000, 50_000));
    assert_eq!((outcome, draws), (Ok(true), 0));
    let mark = load(&profile.database).unwrap().unwrap();
    let rounds = mark.mailbox(&mailboxes[0]).unwrap().rounds();
    assert_eq!(
        (rounds.len(), rounds[0].written_at(), rounds[0].deadline()),
        (1, 1_000, 9_000)
    );
    assert_eq!(rounds[0].keys.len(), 2);
}

#[test]
fn a_list_whose_revoked_keys_are_all_rotated_for_draws_no_mark() {
    let profile = Profile::new();
    let (revoked, mailboxes) = (key(), [network(b"public")]);
    profile
        .join(&[revoked], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let due = profile.due(&mailboxes, 9_000);
    complete(&profile.database, &due[0]).unwrap();
    let before = load(&profile.database).unwrap();
    // The replay of a list that revokes the same key, at any later time.
    let (outcome, draws) = profile.join(&[revoked], &mailboxes, (99_000, 120_000));
    assert_eq!((outcome, draws), (Ok(false), 0));
    assert_eq!(
        load(&profile.database).unwrap(),
        before,
        "nothing was written"
    );
}

#[test]
fn a_list_whose_revoked_keys_are_all_pending_draws_no_second_round() {
    let profile = Profile::new();
    let (revoked, mailboxes) = (key(), [network(b"public")]);
    profile
        .join(&[revoked], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    profile.due(&mailboxes, 9_000);
    let (outcome, draws) = profile.join(&[revoked], &mailboxes, (9_500, 99_000));
    assert_eq!(
        (outcome, draws),
        (Ok(false), 0),
        "the key is in the sealed round"
    );
}

#[test]
fn a_clamped_deadline_survives_a_reload() {
    let mut profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[key()], &mailboxes, (1_000_000, 1_150_000))
        .0
        .unwrap();
    // The clock reads far earlier: nothing is due, but the clamp is stored.
    assert_eq!(profile.due(&mailboxes, 100).len(), 0);
    profile.restart();
    let mark = load(&profile.database).unwrap().unwrap();
    let round = &mark.mailbox(&mailboxes[0]).unwrap().rounds()[0];
    assert_eq!((round.written_at(), round.deadline()), (100, 100 + MAXIMUM));
    assert!(!round.is_sealed());
}

#[test]
fn a_join_after_a_clock_set_back_below_a_sealed_round_leaves_a_record_that_loads_and_completes() {
    let mut profile = Profile::new();
    let (first, late, mailboxes) = (key(), key(), [network(b"public")]);
    let deadline = 1_000_000 + MAXIMUM;
    profile
        .join(&[first], &mailboxes, (1_000_000, deadline))
        .0
        .unwrap();
    let due = profile.due(&mailboxes, deadline);
    assert_eq!(due.len(), 1, "the rotation of round 1 started and retries");
    // The clock is corrected back to 500; another own device is revoked.
    let (outcome, draws) = profile.join(&[late], &mailboxes, (500, 900));
    assert_eq!((outcome, draws), (Ok(true), 1));
    profile.restart();
    let mark = load(&profile.database).unwrap().unwrap();
    let rounds = mark.mailbox(&mailboxes[0]).unwrap().rounds();
    assert_eq!(
        (
            rounds[0].written_at(),
            rounds[0].deadline(),
            rounds[0].is_sealed()
        ),
        (500, 500 + MAXIMUM, true)
    );
    assert_eq!((rounds[1].written_at(), rounds[1].deadline()), (500, 900));
    // Round 1 still completes, and round 2 stays.
    complete(&profile.database, &due[0]).unwrap();
    let mark = load(&profile.database).unwrap().unwrap();
    let mailbox = mark.mailbox(&mailboxes[0]).unwrap();
    assert!(mailbox.is_rotated_for(&first) && !mailbox.is_rotated_for(&late));
    assert_eq!(mailbox.rounds().len(), 1);
}

#[test]
fn the_networks_and_the_rotated_for_keys_of_a_stored_mark_are_listed_in_byte_order() {
    let profile = Profile::new();
    let keys = sorted_keys(2);
    let mailboxes = [network(b"public"), network(b"private")];
    profile.join(&keys, &mailboxes, (1_000, 9_000)).0.unwrap();
    for round in profile.due(&mailboxes, 9_000) {
        complete(&profile.database, &round).unwrap();
    }
    let mark = load(&profile.database).unwrap().unwrap();
    assert_eq!(
        mark.networks().cloned().collect::<Vec<_>>(),
        vec![network(b"private"), network(b"public")]
    );
    for network in &mailboxes {
        let schedule = mark.mailbox(network).unwrap();
        assert_eq!(schedule.rotated_for().copied().collect::<Vec<_>>(), keys);
    }
}

#[test]
fn a_due_round_is_sealed_and_stored_and_comes_back_until_it_completes() {
    let mut profile = Profile::new();
    let (revoked, mailboxes) = (key(), [network(b"public")]);
    profile
        .join(&[revoked], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    assert_eq!(profile.due(&mailboxes, 8_999).len(), 0);
    let due = profile.due(&mailboxes, 9_000);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].network(), &mailboxes[0]);
    assert_eq!(due[0].keys().collect::<Vec<_>>(), vec![&revoked]);
    profile.restart();
    let again = profile.due(&mailboxes, 9_001);
    assert_eq!(again, due, "the rotation goes on until the round completes");
    let mark = load(&profile.database).unwrap().unwrap();
    assert!(mark.mailbox(&mailboxes[0]).unwrap().rounds()[0].is_sealed());
}

#[test]
fn a_network_that_no_longer_holds_an_own_mailbox_is_not_reported() {
    let profile = Profile::new();
    let (kept, removed) = (network(b"kept"), network(b"removed"));
    profile
        .join(&[key()], &[kept.clone(), removed], (1_000, 9_000))
        .0
        .unwrap();
    let due = profile.due(std::slice::from_ref(&kept), 9_000);
    assert_eq!(
        due.iter().map(DueRound::network).collect::<Vec<_>>(),
        vec![&kept]
    );
}

#[test]
fn completing_a_round_moves_its_keys_and_removes_it_for_good() {
    let mut profile = Profile::new();
    let (revoked, mailboxes) = (key(), [network(b"public")]);
    profile
        .join(&[revoked], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let due = profile.due(&mailboxes, 9_000);
    complete(&profile.database, &due[0]).unwrap();
    profile.restart();
    let mark = load(&profile.database).unwrap().unwrap();
    let mailbox = mark.mailbox(&mailboxes[0]).unwrap();
    assert!(mailbox.is_rotated_for(&revoked));
    assert_eq!(mailbox.rounds().len(), 0);
    assert_eq!(profile.due(&mailboxes, 99_000).len(), 0);
    assert_eq!(
        complete(&profile.database, &due[0]),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationRoundUnknown))
    );
}

#[test]
fn the_completion_is_stored_with_the_transaction_that_carries_it_or_not_at_all() {
    let profile = Profile::new();
    let (revoked, mailboxes) = (key(), [network(b"public")]);
    profile
        .join(&[revoked], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let due = profile.due(&mailboxes, 9_000);
    let refused = StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged);
    let outcome: Result<(), StoreError> = profile.database.transaction(|transaction| {
        complete_in(transaction, &due[0])?;
        Err(refused)
    });
    assert_eq!(outcome, Err(refused));
    let mark = load(&profile.database).unwrap().unwrap();
    assert!(
        !mark
            .mailbox(&mailboxes[0])
            .unwrap()
            .is_rotated_for(&revoked)
    );
    complete(&profile.database, &due[0]).unwrap();
}

#[test]
fn a_failing_draw_stores_nothing() {
    let profile = Profile::new();
    let mailboxes = [network(b"a"), network(b"b")];
    let refused = StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged);
    let calls = Cell::new(0);
    let outcome: Result<bool, StoreError> = profile.database.transaction(|transaction| {
        join_in(
            transaction,
            (&[key()], &mailboxes),
            (1_000, MAXIMUM),
            |_| {
                calls.set(calls.get() + 1);
                // The first mailbox draws, the second fails.
                if calls.get() == 1 {
                    Ok(9_000)
                } else {
                    Err(refused)
                }
            },
        )
    });
    assert_eq!(outcome, Err(refused));
    assert_eq!(
        load(&profile.database).unwrap(),
        None,
        "not even the first mailbox"
    );
}

#[test]
fn a_device_with_more_mailboxes_than_networks_an_identity_lists_is_refused_with_nothing_stored() {
    let profile = Profile::new();
    let mailboxes: Vec<NetworkId> = (0..=MAX_NETWORKS)
        .map(|index| network(&u16::try_from(index).unwrap().to_be_bytes()))
        .collect();
    let (outcome, draws) = profile.join(&[key()], &mailboxes, (1_000, 9_000));
    assert_eq!(
        outcome,
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkFull))
    );
    assert_eq!(draws, 0);
    assert_eq!(load(&profile.database).unwrap(), None);
    // Control: the cap itself is not refused.
    let (outcome, draws) = profile.join(&[key()], &mailboxes[..MAX_NETWORKS], (1_000, 9_000));
    assert_eq!((outcome, draws), (Ok(true), MAX_NETWORKS));
}

#[test]
fn more_keys_than_a_device_list_names_in_one_mailbox_are_refused() {
    let profile = Profile::new();
    let mailboxes = [network(b"public")];
    let keys = sorted_keys(MAX_DEVICE_ENTRIES + 1);
    let (outcome, _) = profile.join(&keys, &mailboxes, (1_000, 9_000));
    assert_eq!(
        outcome,
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkFull))
    );
    assert_eq!(load(&profile.database).unwrap(), None);
    let (outcome, _) = profile.join(&keys[..MAX_DEVICE_ENTRIES], &mailboxes, (1_000, 9_000));
    assert_eq!(outcome, Ok(true), "control: the cap itself fits");
}

#[test]
fn a_stored_record_that_is_not_canonical_is_refused_and_not_written_over() {
    let profile = Profile::new();
    profile
        .database
        .put("own.rotation_mark.v1", &[1, 0])
        .unwrap();
    let malformed = StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed);
    assert_eq!(load(&profile.database), Err(malformed));
    let (outcome, _) = profile.join(&[key()], &[network(b"public")], (1_000, 9_000));
    assert_eq!(outcome, Err(malformed));
    assert_eq!(
        profile
            .database
            .get("own.rotation_mark.v1")
            .unwrap()
            .unwrap()
            .as_slice(),
        &[1, 0]
    );
}

#[test]
fn a_deadline_that_is_not_later_than_now_stores_nothing() {
    let profile = Profile::new();
    let (outcome, _) = profile.join(&[key()], &[network(b"public")], (1_000, 1_000));
    assert_eq!(
        outcome,
        Err(StoreError::OwnDevice(
            OwnDeviceError::RotationDeadlineInvalid
        ))
    );
    assert_eq!(load(&profile.database).unwrap(), None);
}

#[test]
fn two_mailboxes_get_their_own_deadline_from_their_own_draw() {
    let profile = Profile::new();
    let mailboxes = [network(b"a"), network(b"b")];
    let revoked = key();
    let deadlines = Cell::new(10_000);
    profile
        .database
        .transaction(|transaction| {
            join_in(
                transaction,
                (&[revoked], &mailboxes),
                (1_000, MAXIMUM),
                |_| {
                    deadlines.set(deadlines.get() + 500);
                    Ok::<_, StoreError>(deadlines.get())
                },
            )
        })
        .unwrap();
    let mark = load(&profile.database).unwrap().unwrap();
    let deadline_of = |network: &NetworkId| mark.mailbox(network).unwrap().rounds()[0].deadline();
    assert_eq!(
        (deadline_of(&mailboxes[0]), deadline_of(&mailboxes[1])),
        (10_500, 11_000)
    );
}

/// A profile with a joined revocation and its round due and sealed.
fn profile_with_a_due_round() -> (Profile, [NetworkId; 1], DueRound) {
    let profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[key()], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let due = profile.due(&mailboxes, 9_000).remove(0);
    (profile, mailboxes, due)
}

#[test]
fn a_link_is_stored_with_the_round_and_comes_back_after_a_restart() {
    let (mut profile, mailboxes, due) = profile_with_a_due_round();
    assert_eq!(profile.links(&mailboxes, 9_001), vec![None], "none before");

    profile.link(&due, 2).unwrap();

    assert_eq!(profile.stored_link(&mailboxes[0]), Some(2), "in the record");
    profile.restart();
    assert_eq!(
        profile.links(&mailboxes, 9_002),
        vec![Some(2)],
        "the round the store hands out again names the version"
    );
    assert_eq!(profile.stored_link(&mailboxes[0]), Some(2));
}

#[test]
fn a_second_link_of_the_same_round_is_refused_and_the_first_stays() {
    let (profile, mailboxes, due) = profile_with_a_due_round();
    profile.link(&due, 2).unwrap();

    let second = profile.link(&due, 3);

    assert!(second.is_err(), "the link is written once");
    assert_eq!(profile.stored_link(&mailboxes[0]), Some(2));
    assert_eq!(profile.links(&mailboxes, 9_001), vec![Some(2)]);
}

#[test]
fn a_version_below_2_is_not_stored_as_a_link() {
    // The first registration is version 1; a rotation reaches a later one.
    let (profile, mailboxes, due) = profile_with_a_due_round();
    for version in [0, 1] {
        assert!(profile.link(&due, version).is_err(), "version {version}");
    }
    assert_eq!(profile.stored_link(&mailboxes[0]), None);
    assert!(load(&profile.database).is_ok(), "the record still decodes");

    profile.link(&due, 2).unwrap();
    assert_eq!(profile.stored_link(&mailboxes[0]), Some(2), "control");
}

#[test]
fn a_link_for_a_round_the_store_never_handed_out_is_refused() {
    let (profile, mailboxes, _) = profile_with_a_due_round();
    let invented = DueRound::new(mailboxes[0].clone(), set_of(&[key()]));
    let unknown_network = DueRound::new(network(b"elsewhere"), set_of(&[key()]));
    let before = load(&profile.database).unwrap();
    assert_eq!(
        profile.link(&invented, 2),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationRoundUnknown))
    );
    assert_eq!(
        profile.link(&unknown_network, 2),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationRoundUnknown))
    );
    assert_eq!(load(&profile.database).unwrap(), before, "nothing stored");
}

#[test]
fn a_link_for_a_completed_round_is_refused() {
    let (profile, _, due) = profile_with_a_due_round();
    complete(&profile.database, &due).unwrap();

    assert_eq!(
        profile.link(&due, 2),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationRoundUnknown))
    );
}

#[test]
fn completing_a_linked_round_removes_the_round_and_its_link() {
    let (mut profile, mailboxes, due) = profile_with_a_due_round();
    profile.link(&due, 2).unwrap();
    assert_eq!(profile.stored_link(&mailboxes[0]), Some(2), "linked first");

    complete(&profile.database, &due).unwrap();
    profile.restart();

    assert_eq!(profile.stored_link(&mailboxes[0]), None);
    assert_eq!(profile.links(&mailboxes, 99_000), Vec::<Option<u64>>::new());
    let mark = load(&profile.database).unwrap().unwrap();
    assert_eq!(mark.mailbox(&mailboxes[0]).unwrap().rounds().len(), 0);
}

#[test]
fn a_link_and_a_failing_step_in_one_transaction_store_neither() {
    let (profile, mailboxes, due) = profile_with_a_due_round();
    let outcome: Result<(), StoreError> = profile.database.transaction(|transaction| {
        record_rotation_in(transaction, &due, 2)?;
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged))
    });
    assert_eq!(
        outcome,
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkChanged))
    );
    assert_eq!(profile.stored_link(&mailboxes[0]), None, "rolled back");
    // Control: the same link in a transaction that commits is stored.
    profile.link(&due, 2).unwrap();
    assert_eq!(profile.stored_link(&mailboxes[0]), Some(2));
}

/// The bytes of the stored record, for the tests that prove a read writes
/// nothing.
fn record_bytes(profile: &Profile) -> Option<Vec<u8>> {
    profile
        .database
        .get("own.rotation_mark.v1")
        .unwrap()
        .map(|record| record.to_vec())
}

#[test]
fn no_stored_mark_means_no_rotation_that_is_not_finished() {
    let profile = Profile::new();

    assert_eq!(
        unfinished(&profile.database, &[network(b"public")]),
        Ok(Vec::new())
    );
}

#[test]
fn a_pending_round_is_not_finished_in_its_network_and_only_there() {
    let profile = Profile::new();
    let (public, private) = (network(b"public"), network(b"private"));
    profile
        .join(&[key()], std::slice::from_ref(&public), (1_000, 9_000))
        .0
        .unwrap();

    assert_eq!(
        unfinished(&profile.database, &[private.clone(), public.clone()]),
        Ok(vec![public])
    );
}

#[test]
fn the_networks_are_listed_in_ascending_byte_order() {
    let profile = Profile::new();
    let mailboxes = [network(b"c"), network(b"a"), network(b"b")];
    profile
        .join(&[key()], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();

    assert_eq!(
        unfinished(&profile.database, &mailboxes),
        Ok(vec![network(b"a"), network(b"b"), network(b"c")])
    );
}

#[test]
fn a_sealed_round_is_not_finished_until_it_completes() {
    let profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[key()], &mailboxes, (1_000, 9_000))
        .0
        .unwrap();
    let due = profile.due(&mailboxes, 9_000);
    assert_eq!(due.len(), 1, "the round is sealed now");

    assert_eq!(
        unfinished(&profile.database, &mailboxes),
        Ok(mailboxes.to_vec())
    );
    complete(&profile.database, &due[0]).unwrap();
    assert_eq!(
        unfinished(&profile.database, &mailboxes),
        Ok(Vec::new()),
        "a completed round leaves its keys as rotated for and no round"
    );
}

#[test]
fn a_network_that_holds_no_own_mailbox_any_more_is_not_listed() {
    let profile = Profile::new();
    let (kept, removed) = (network(b"kept"), network(b"removed"));
    profile
        .join(&[key()], &[kept.clone(), removed], (1_000, 9_000))
        .0
        .unwrap();

    assert_eq!(
        unfinished(&profile.database, std::slice::from_ref(&kept)),
        Ok(vec![kept])
    );
    assert_eq!(unfinished(&profile.database, &[]), Ok(Vec::new()));
}

#[test]
fn the_read_writes_nothing_where_the_due_call_would_clamp_and_seal() {
    let profile = Profile::new();
    let mailboxes = [network(b"public")];
    profile
        .join(&[key()], &mailboxes, (1_000_000, 1_009_000))
        .0
        .unwrap();
    let stored = record_bytes(&profile);

    let listed = unfinished(&profile.database, &mailboxes);

    assert_eq!(listed, Ok(mailboxes.to_vec()));
    assert_eq!(record_bytes(&profile), stored, "no seal, no clamp");
    // Control: the due call at a time before the round was written does write.
    profile.due(&mailboxes, 5_000);
    assert_ne!(record_bytes(&profile), stored);
}

#[test]
fn a_stored_mark_that_does_not_decode_is_refused_and_left_as_it_is() {
    let profile = Profile::new();
    profile
        .database
        .put("own.rotation_mark.v1", b"not a mark")
        .unwrap();
    let stored = record_bytes(&profile);

    assert_eq!(
        unfinished(&profile.database, &[network(b"public")]),
        Err(StoreError::OwnDevice(OwnDeviceError::RotationMarkMalformed))
    );
    assert_eq!(record_bytes(&profile), stored);
}
