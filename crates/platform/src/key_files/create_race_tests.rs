// SPDX-License-Identifier: AGPL-3.0-only
//! Several callers create the same key file at once (card PS-693, review
//! SL-PS693 finding F2): exactly one create succeeds, the file holds the bytes
//! of that caller, and every other caller is told the file exists.
//!
//! Moved here from `tests/key_file_create_race.rs` by card PS-865: the public
//! `create_new_atomically` now takes a target minted under the profile lock,
//! and one lock cannot serve concurrent creators, so the property of the
//! exclusive create itself is pinned on the private form that takes a path.

use std::io;
use std::sync::{Arc, Barrier};

use super::create_new_atomically_at;

/// Callers racing on one path in each round.
const CALLERS: usize = 4;
/// Rounds, each on a new path, so the interleavings differ.
const ROUNDS: usize = 300;
/// Length of the bytes of one caller; long enough that a write is not one
/// instruction.
const BYTES_LEN: usize = 4096;

/// The bytes caller `caller` tries to commit: every byte names the caller.
fn bytes_of(caller: usize) -> Vec<u8> {
    vec![u8::try_from(caller).expect("a small caller number") + 1; BYTES_LEN]
}

/// What one round of racing callers did.
struct Round {
    outcomes: Vec<(usize, io::Result<()>)>,
    committed: Option<Vec<u8>>,
    leftovers: Vec<String>,
}

fn race_once() -> Round {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db.rootkey");
    let barrier = Arc::new(Barrier::new(CALLERS));
    let handles: Vec<_> = (0..CALLERS)
        .map(|caller| {
            let path = path.clone();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                (caller, create_new_atomically_at(&path, &bytes_of(caller)))
            })
        })
        .collect();
    let outcomes = handles
        .into_iter()
        .map(|handle| handle.join().expect("a caller panicked"))
        .collect();
    let leftovers = std::fs::read_dir(directory.path())
        .expect("read the directory")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name != "profile.db.rootkey")
        .collect();
    Round {
        outcomes,
        committed: std::fs::read(&path).ok(),
        leftovers,
    }
}

#[test]
fn of_several_callers_on_one_path_exactly_one_wins_and_its_file_keeps_its_own_bytes() {
    for _ in 0..ROUNDS {
        let round = race_once();

        let winners: Vec<usize> = round
            .outcomes
            .iter()
            .filter(|(_, outcome)| outcome.is_ok())
            .map(|(caller, _)| *caller)
            .collect();
        assert_eq!(winners.len(), 1, "exactly one create succeeds");
        assert_eq!(round.committed, Some(bytes_of(winners[0])));
    }
}

#[test]
fn every_caller_that_loses_the_race_is_told_the_file_exists() {
    for _ in 0..ROUNDS {
        let round = race_once();

        for (caller, outcome) in &round.outcomes {
            if let Err(error) = outcome {
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::AlreadyExists,
                    "caller {caller} lost with another error: {error}"
                );
            }
        }
    }
}

#[test]
fn a_race_leaves_no_temporary_file_behind() {
    for _ in 0..ROUNDS {
        let round = race_once();

        assert!(round.leftovers.is_empty(), "left: {:?}", round.leftovers);
    }
}
