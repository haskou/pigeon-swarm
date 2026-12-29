// SPDX-License-Identifier: AGPL-3.0-only
//! The answer of each operation for each answer of the chip. The chip of these
//! tests only replays answers: what a real one gives is in `mac_tests`.

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::*;
use crate::keystore::hybrid::tests::check_of;

/// Long enough for any answer here, so that no test depends on the machine.
const PATIENT: Duration = Duration::from_secs(60);

/// The bound of a wait that a defect makes endless.
const SOON: Duration = Duration::from_secs(5);

/// A good answer of the chip: 32 bytes of 1 and 32 bytes of 2.
const GOOD: Result<HalvesWritten, Failure> = Ok(HalvesWritten { ecdh: 32, kem: 32 });

const ALL_FAILURES: [Failure; 16] = [
    Failure::Absent,
    Failure::InputLength,
    Failure::AccessControl,
    Failure::MakeEcdhKey,
    Failure::MakeKemKey,
    Failure::EcdhKeyFileSize,
    Failure::KemKeyFileSize,
    Failure::PublicKeySize,
    Failure::LoadEcdhKey,
    Failure::LoadKemKey,
    Failure::PeerPoint,
    Failure::KeyAgreement,
    Failure::Decapsulation,
    Failure::EcdhHalfLength,
    Failure::KemHalfLength,
    Failure::Unknown,
];
const KEY_REFUSALS: [Failure; 4] = [
    Failure::LoadEcdhKey,
    Failure::LoadKemKey,
    Failure::KeyAgreement,
    Failure::Decapsulation,
];

/// A chip that gives the answers of its lists in order and fails the test when
/// it is asked once more.
#[derive(Clone, Default)]
struct ReplayedChip {
    probes: Answers,
    keys: Answers,
    results: Answers,
    /// The bytes written for the two results.
    bytes: Option<(u8, u8)>,
}

type Answers = Arc<Mutex<VecDeque<Result<HalvesWritten, Failure>>>>;

impl ReplayedChip {
    fn new(
        probes: &[Result<HalvesWritten, Failure>],
        results: &[Result<HalvesWritten, Failure>],
    ) -> Self {
        let list =
            |answers: &[_]| Arc::new(Mutex::new(answers.iter().copied().collect::<VecDeque<_>>()));
        Self {
            probes: list(probes),
            keys: Answers::default(),
            results: list(results),
            bytes: None,
        }
    }

    fn write(&self, halves: &mut Halves) {
        let (ecdh, kem) = self.bytes.unwrap_or((1, 2));
        halves.ecdh.bytes_mut().fill(ecdh);
        halves.kem.bytes_mut().fill(kem);
    }

    fn assert_all_asked(&self, row: &str) {
        for answers in [&self.probes, &self.keys, &self.results] {
            assert!(answers.lock().expect("answers").is_empty(), "{row}");
        }
    }
}

fn next(answers: &Answers) -> Result<HalvesWritten, Failure> {
    let answer = answers.lock().expect("answers").pop_front();
    answer.expect("the chip is asked no more than the test says")
}

impl ChipCalls for ReplayedChip {
    fn probe(&self, halves: &mut Halves) -> Result<HalvesWritten, Failure> {
        self.write(halves);
        next(&self.probes)
    }

    fn create(&self) -> Result<HybridKey, Failure> {
        next(&self.keys).map(|_| HybridKey {
            ecdh_key_file: vec![3],
            kem_key_file: vec![4],
            kem_public_key: Box::new([5; 1568]),
        })
    }

    fn derive(&self, question: &Question, halves: &mut Halves) -> Result<HalvesWritten, Failure> {
        assert_eq!(question.ecdh_key_file, [8; 284]);
        assert_eq!(question.kem_key_file, [9; 3000]);
        assert_eq!(question.peer, [4; PEER_POINT_LEN]);
        assert_eq!(*question.ciphertext, [7; CIPHERTEXT_LEN]);
        self.write(halves);
        next(&self.results)
    }
}

fn state() -> &'static ChipState {
    Box::leak(Box::new(ChipState::new()))
}

fn question() -> Question {
    let locator = HybridLocator::encode(&[7; CIPHERTEXT_LEN], &[8; 284], &[9; 3000], check_of);
    let locator = locator.expect("a locator");
    let locator = HybridLocator::decode(&locator, check_of).expect("a locator");
    Question::new(&locator, &[4; PEER_POINT_LEN])
}

/// The answer of [`derive`] and the 64 bytes of its buffer.
fn derived(
    chip: &ReplayedChip,
    state: &'static ChipState,
) -> (Result<HalvesWritten, FactorSourceError>, Vec<u8>) {
    let mut out = RawOutput::with_length(2 * HALF_LEN).expect("a valid length");
    let answer = derive(chip.clone(), state, PATIENT, question(), &mut out);
    (answer, out.bytes().to_vec())
}

fn temporary(reason: TemporaryReason) -> FactorSourceError {
    FactorSourceError::Temporary(reason)
}

/// The error of a call that stopped at `failure`, written by hand.
fn expected_error(failure: Failure) -> FactorSourceError {
    temporary(match failure {
        Failure::Absent => TemporaryReason::ServiceUnavailable,
        Failure::InputLength
        | Failure::EcdhKeyFileSize
        | Failure::KemKeyFileSize
        | Failure::PublicKeySize
        | Failure::PeerPoint
        | Failure::EcdhHalfLength
        | Failure::KemHalfLength => TemporaryReason::AdapterFault,
        _ => TemporaryReason::Unclassified,
    })
}

#[test]
fn a_creation_that_fails_at_any_step_is_temporary() {
    for failure in ALL_FAILURES {
        let chip = ReplayedChip::default();
        chip.keys.lock().expect("answers").push_back(Err(failure));
        let answer = create(chip.clone(), state(), PATIENT);
        assert_eq!(answer.err(), Some(expected_error(failure)), "{failure:?}");
        chip.assert_all_asked("the chip is asked once");
    }
}

#[test]
fn a_creation_returns_the_key_files_and_the_public_key() {
    let chip = ReplayedChip::default();
    chip.keys.lock().expect("answers").push_back(GOOD);
    let Ok(key) = create(chip, state(), PATIENT) else {
        panic!("a key is made");
    };
    assert_eq!((key.ecdh_key_file, key.kem_key_file), (vec![3], vec![4]));
    assert_eq!(*key.kem_public_key, [5; 1568]);
}

#[test]
fn a_result_is_copied_with_its_two_counts_as_the_chip_gave_them() {
    for (ecdh, kem) in [(32, 32), (31, 33), (0, 64)] {
        let written = HalvesWritten { ecdh, kem };
        let chip = ReplayedChip::new(&[], &[Ok(written)]);
        let (answer, bytes) = derived(&chip, state());
        assert_eq!(answer, Ok(written));
        assert_eq!(bytes, [[1; HALF_LEN], [2; HALF_LEN]].concat());
    }
}

#[test]
fn a_failure_that_is_no_refusal_of_a_key_is_temporary_and_asks_nothing_more() {
    for failure in ALL_FAILURES {
        if KEY_REFUSALS.contains(&failure) {
            continue;
        }
        let chip = ReplayedChip::new(&[], &[Err(failure)]);
        let (answer, bytes) = derived(&chip, state());
        assert_eq!(answer, Err(expected_error(failure)), "{failure:?}");
        assert_eq!(bytes, [0; 2 * HALF_LEN], "{failure:?}");
        chip.assert_all_asked("the chip is asked once");
    }
}

#[test]
fn a_key_is_lost_only_when_fresh_keys_work_and_its_files_are_refused_twice() {
    for first in KEY_REFUSALS {
        for second in KEY_REFUSALS {
            let chip = ReplayedChip::new(&[GOOD], &[Err(first), Err(second)]);
            let (answer, bytes) = derived(&chip, state());
            assert_eq!(
                answer,
                Err(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
                "{first:?} {second:?}"
            );
            assert_eq!(bytes, [0; 2 * HALF_LEN]);
            chip.assert_all_asked("a probe between two tries");
        }
    }
}

#[test]
fn a_refused_key_beside_a_probe_that_fails_is_temporary_and_not_tried_again() {
    let short = Ok(HalvesWritten { ecdh: 32, kem: 31 });
    let probes = ALL_FAILURES.map(Err).into_iter().chain([short]);
    for probe in probes {
        for refusal in KEY_REFUSALS {
            let chip = ReplayedChip::new(&[probe], &[Err(refusal)]);
            let (answer, bytes) = derived(&chip, state());
            assert_eq!(
                answer,
                Err(temporary(TemporaryReason::Unclassified)),
                "{refusal:?} {probe:?}"
            );
            assert_eq!(bytes, [0; 2 * HALF_LEN]);
            chip.assert_all_asked("one try and one probe");
        }
    }
}

#[test]
fn a_second_try_that_works_gives_the_result() {
    for refusal in KEY_REFUSALS {
        let chip = ReplayedChip::new(&[GOOD], &[Err(refusal), GOOD]);
        let (answer, bytes) = derived(&chip, state());
        assert_eq!(answer.ok(), GOOD.ok(), "{refusal:?}");
        assert_eq!(bytes, [[1; HALF_LEN], [2; HALF_LEN]].concat());
    }
}

#[test]
fn a_second_try_that_fails_in_another_way_is_temporary() {
    for failure in ALL_FAILURES {
        if KEY_REFUSALS.contains(&failure) {
            continue;
        }
        let chip = ReplayedChip::new(&[GOOD], &[Err(Failure::Decapsulation), Err(failure)]);
        let (answer, _) = derived(&chip, state());
        assert_eq!(
            answer,
            Err(temporary(TemporaryReason::Unclassified)),
            "{failure:?}"
        );
    }
}

#[test]
fn only_a_mac_without_the_chip_is_absent_and_every_other_failed_probe_is_temporary() {
    for failure in ALL_FAILURES {
        let expected = match failure {
            Failure::Absent => Availability::Absent,
            _ => Availability::Temporary(TemporaryReason::Unclassified),
        };
        let chip = ReplayedChip::new(&[Err(failure)], &[]);
        assert_eq!(available(chip, state(), PATIENT), expected, "{failure:?}");
    }
}

#[test]
fn a_probe_needs_32_bytes_of_each_result_that_are_not_all_zero() {
    let unclassified = Availability::Temporary(TemporaryReason::Unclassified);
    for (ecdh, kem) in [(31, 32), (33, 32), (32, 31), (32, 33), (0, 64)] {
        let chip = ReplayedChip::new(&[Ok(HalvesWritten { ecdh, kem })], &[]);
        assert_eq!(available(chip, state(), PATIENT), unclassified);
    }
    for (bytes, expected) in [
        ((0, 2), unclassified),
        ((1, 0), unclassified),
        ((1, 1), Availability::Present),
    ] {
        let mut chip = ReplayedChip::new(&[GOOD], &[]);
        chip.bytes = Some(bytes);
        assert_eq!(available(chip, state(), PATIENT), expected, "{bytes:?}");
    }
}

#[test]
fn a_present_chip_is_remembered_until_a_call_fails() {
    let state = state();
    let chip = ReplayedChip::new(&[GOOD, GOOD, GOOD], &[GOOD, Err(Failure::Unknown)]);
    let probes_left = || chip.probes.lock().expect("answers").len();
    let ask = || available(chip.clone(), state, PATIENT);

    assert_eq!((ask(), probes_left()), (Availability::Present, 2));
    assert_eq!((ask(), probes_left()), (Availability::Present, 2));
    assert!(derived(&chip, state).0.is_ok());
    assert_eq!((ask(), probes_left()), (Availability::Present, 2));
    assert!(derived(&chip, state).0.is_err());
    assert_eq!((ask(), probes_left()), (Availability::Present, 1));

    chip.keys.lock().expect("answers").push_back(GOOD);
    assert!(create(chip.clone(), state, PATIENT).is_ok());
    assert_eq!((ask(), probes_left()), (Availability::Present, 1));
    let failed = Err(Failure::MakeKemKey);
    chip.keys.lock().expect("answers").push_back(failed);
    assert!(create(chip.clone(), state, PATIENT).is_err());
    assert_eq!((ask(), probes_left()), (Availability::Present, 0));
}

#[test]
fn a_failed_probe_is_not_remembered() {
    let state = state();
    let chip = ReplayedChip::new(&[Err(Failure::Absent), GOOD], &[]);
    assert_eq!(
        available(chip.clone(), state, PATIENT),
        Availability::Absent
    );
    assert_eq!(available(chip, state, PATIENT), Availability::Present);
}

/// A chip that says when it is asked and answers when it is told to, or panics
/// when nobody can tell it any more.
struct WaitingChip {
    asked: Sender<()>,
    answer: Receiver<()>,
}

impl ChipCalls for WaitingChip {
    fn probe(&self, halves: &mut Halves) -> Result<HalvesWritten, Failure> {
        halves.ecdh.bytes_mut().fill(1);
        halves.kem.bytes_mut().fill(2);
        self.asked.send(()).expect("the test waits");
        self.answer.recv().expect("told to answer");
        GOOD
    }

    fn create(&self) -> Result<HybridKey, Failure> {
        Err(Failure::Unknown)
    }

    fn derive(&self, _question: &Question, halves: &mut Halves) -> Result<HalvesWritten, Failure> {
        self.probe(halves)
    }
}

fn wait_until_the_worker_ended(state: &ChipState) {
    let started = Instant::now();
    while state.asked.load(Ordering::Acquire) {
        assert!(started.elapsed() < SOON, "the worker ends");
        thread::yield_now();
    }
}

#[test]
fn a_chip_that_does_not_answer_is_interrupted_and_busy_until_its_worker_ends() {
    let state = state();
    let (asked, was_asked) = mpsc::channel();
    let (tell, answer) = mpsc::channel();
    let chip = WaitingChip { asked, answer };
    let mut out = RawOutput::with_length(2 * HALF_LEN).expect("a valid length");

    let late = derive(chip, state, Duration::from_millis(1), question(), &mut out);
    assert_eq!(late, Err(temporary(TemporaryReason::ServiceInterrupted)));
    was_asked.recv().expect("the chip was asked");

    let busy = temporary(TemporaryReason::Busy);
    let untouched = ReplayedChip::default();
    assert_eq!(derived(&untouched, state).0, Err(busy));
    assert_eq!(
        create(untouched.clone(), state, PATIENT).err(),
        Some(busy),
        "no second worker"
    );
    assert_eq!(
        available(untouched, state, PATIENT),
        Availability::Temporary(TemporaryReason::Busy)
    );

    tell.send(()).expect("the worker still waits");
    wait_until_the_worker_ended(state);
    assert_eq!(out.bytes(), &[0; 2 * HALF_LEN], "a late answer is dropped");
    let chip = ReplayedChip::new(&[GOOD], &[]);
    assert_eq!(available(chip, state, PATIENT), Availability::Present);
}

#[test]
fn a_late_probe_is_interrupted_and_not_remembered() {
    let state = state();
    let (asked, _was_asked) = mpsc::channel();
    let (tell, answer) = mpsc::channel();
    let chip = WaitingChip { asked, answer };
    assert_eq!(
        available(chip, state, Duration::from_millis(1)),
        Availability::Temporary(TemporaryReason::ServiceInterrupted)
    );
    tell.send(()).expect("the worker still waits");
    wait_until_the_worker_ended(state);
    let chip = ReplayedChip::new(&[Err(Failure::Absent)], &[]);
    assert_eq!(available(chip, state, PATIENT), Availability::Absent);
}

#[test]
fn a_worker_that_panics_is_a_temporary_failure_and_ends_its_turn() {
    let state = state();
    let (asked, _was_asked) = mpsc::channel();
    let (tell, answer) = mpsc::channel();
    drop(tell);
    let chip = WaitingChip { asked, answer };
    assert_eq!(
        available(chip, state, PATIENT),
        Availability::Temporary(TemporaryReason::Unclassified)
    );
    wait_until_the_worker_ended(state);
}

#[test]
fn the_deadline_is_ten_seconds() {
    assert_eq!(DEADLINE, Duration::from_secs(10));
}
