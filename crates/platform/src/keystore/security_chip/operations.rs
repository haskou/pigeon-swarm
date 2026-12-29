// SPDX-License-Identifier: AGPL-3.0-only
//! The operations over the security chip and what a failure means (ADR 0008
//! sections 2.3 and 2.7).
//!
//! A chip call cannot be cancelled, so an operation runs on a worker thread that
//! owns everything the chip reads and writes. The caller waits for at most
//! [`DEADLINE`]; a late answer is dropped, and so wiped, by the worker. One
//! worker at most asks the chip in this process; a call meanwhile is `Busy`.
//!
//! Only one answer is key loss: the chip refuses the key files, then makes and
//! uses two fresh keys well, then refuses the key files again. Apple names no
//! error for a key of another chip, so the comparison decides and no error
//! number does. Every failure without a class is temporary.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use crate::keystore::hybrid::{
    CIPHERTEXT_LEN, HALF_LEN, HalvesWritten, HybridKey, HybridLocator, PEER_POINT_LEN,
};
use crate::keystore::{Availability, FactorSourceError, KeyLossReason, RawOutput, TemporaryReason};
use crate::locked_memory::LockedBytes;

/// The longest a call of the port waits for the chip: the bound of a Keychain
/// operation (ADR 0008 section 2.7).
pub(super) const DEADLINE: Duration = crate::keystore::keychain::OPERATION_DEADLINE;

/// The name of the worker thread, for the system's thread list.
const WORKER_NAME: &str = "pigeon-chip";

const BUSY: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Busy);
const SERVICE_INTERRUPTED: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::ServiceInterrupted);
const UNCLASSIFIED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Unclassified);
const KEY_REJECTED: FactorSourceError = FactorSourceError::KeyLost(KeyLossReason::KeyRejected);

/// The step at which a call of the leaf failed (`ChipError` of `pigeon-macos`,
/// which only a macOS build has).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Failure {
    Absent,
    InputLength,
    AccessControl,
    MakeEcdhKey,
    MakeKemKey,
    EcdhKeyFileSize,
    KemKeyFileSize,
    PublicKeySize,
    LoadEcdhKey,
    LoadKemKey,
    PeerPoint,
    KeyAgreement,
    Decapsulation,
    EcdhHalfLength,
    KemHalfLength,
    Unknown,
}

impl Failure {
    /// Whether the chip refused a key file, at its load or at its use.
    const fn refuses_the_key(self) -> bool {
        matches!(
            self,
            Self::LoadEcdhKey | Self::LoadKemKey | Self::KeyAgreement | Self::Decapsulation
        )
    }

    /// The error of a call that failed at this step. Never key loss: one
    /// refusal alone does not show that a key is gone.
    #[deny(clippy::wildcard_enum_match_arm)]
    const fn error(self) -> FactorSourceError {
        FactorSourceError::Temporary(match self {
            Self::Absent => TemporaryReason::ServiceUnavailable,
            Self::InputLength
            | Self::EcdhKeyFileSize
            | Self::KemKeyFileSize
            | Self::PublicKeySize
            | Self::PeerPoint
            | Self::EcdhHalfLength
            | Self::KemHalfLength => TemporaryReason::AdapterFault,
            Self::AccessControl
            | Self::MakeEcdhKey
            | Self::MakeKemKey
            | Self::LoadEcdhKey
            | Self::LoadKemKey
            | Self::KeyAgreement
            | Self::Decapsulation
            | Self::Unknown => TemporaryReason::Unclassified,
        })
    }
}

/// The two results of the chip, in locked memory of the worker.
pub(super) struct Halves {
    pub(super) ecdh: LockedBytes<HALF_LEN>,
    pub(super) kem: LockedBytes<HALF_LEN>,
}

/// What the chip is asked with, owned by the worker. No secret in the clear.
pub(super) struct Question {
    pub(super) ecdh_key_file: Vec<u8>,
    pub(super) kem_key_file: Vec<u8>,
    pub(super) peer: [u8; PEER_POINT_LEN],
    pub(super) ciphertext: Box<[u8; CIPHERTEXT_LEN]>,
}

impl Question {
    pub(super) fn new(locator: &HybridLocator<'_>, peer: &[u8; PEER_POINT_LEN]) -> Self {
        Self {
            ecdh_key_file: locator.ecdh_key_file().to_vec(),
            kem_key_file: locator.kem_key_file().to_vec(),
            peer: *peer,
            ciphertext: Box::new(*locator.ciphertext()),
        }
    }
}

/// The three calls of the leaf. Each one waits for the chip with no bound.
pub(super) trait ChipCalls: Send + 'static {
    /// Makes two throwaway keys and uses them.
    fn probe(&self, halves: &mut Halves) -> Result<HalvesWritten, Failure>;
    /// Makes two keys.
    fn create(&self) -> Result<HybridKey, Failure>;
    /// Uses the two keys of `question`.
    fn derive(&self, question: &Question, halves: &mut Halves) -> Result<HalvesWritten, Failure>;
}

/// What the process remembers of the chip.
pub(super) struct ChipState {
    /// A worker asks the chip now.
    asked: AtomicBool,
    /// A probe was good and no call failed since.
    present: AtomicBool,
}

impl ChipState {
    pub(super) const fn new() -> Self {
        Self {
            asked: AtomicBool::new(false),
            present: AtomicBool::new(false),
        }
    }
}

/// The turn of the one worker; ends on drop, also when the worker panics.
struct Turn(&'static ChipState);

impl Turn {
    fn take(state: &'static ChipState) -> Option<Self> {
        // Not `then_some`: a turn made for a busy chip would end the turn of its worker on drop.
        (!state.asked.swap(true, Ordering::AcqRel)).then(|| Self(state))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.asked.store(false, Ordering::Release);
    }
}

/// Whether the chip makes and uses keys now. A good answer is remembered until
/// a call fails; no other answer is.
pub(super) fn available(
    chip: impl ChipCalls,
    state: &'static ChipState,
    deadline: Duration,
) -> Availability {
    if state.present.load(Ordering::Acquire) {
        return Availability::Present;
    }
    match on_the_worker(state, deadline, move || Ok(probe(&chip))) {
        Ok(Ok(())) => {
            state.present.store(true, Ordering::Release);
            Availability::Present
        }
        Ok(Err(Failure::Absent)) => Availability::Absent,
        Err(FactorSourceError::Temporary(reason)) => Availability::Temporary(reason),
        Ok(Err(_)) | Err(FactorSourceError::KeyLost(_)) => {
            Availability::Temporary(TemporaryReason::Unclassified)
        }
    }
}

/// Makes the two keys.
pub(super) fn create(
    chip: impl ChipCalls,
    state: &'static ChipState,
    deadline: Duration,
) -> Result<HybridKey, FactorSourceError> {
    let made = on_the_worker(state, deadline, move || {
        chip.create().map_err(Failure::error)
    });
    forget_after_a_failure(state, made)
}

/// Asks for both results and copies them into `out`, which holds exactly the
/// two halves; an error leaves `out` as it was.
pub(super) fn derive(
    chip: impl ChipCalls,
    state: &'static ChipState,
    deadline: Duration,
    question: Question,
    out: &mut RawOutput,
) -> Result<HalvesWritten, FactorSourceError> {
    let answer = on_the_worker(state, deadline, move || ask_and_compare(&chip, &question));
    let (halves, written) = forget_after_a_failure(state, answer)?;
    let (ecdh, kem) = out.buffer_mut().split_at_mut(HALF_LEN);
    ecdh.copy_from_slice(halves.ecdh.bytes());
    kem.copy_from_slice(halves.kem.bytes());
    Ok(written)
}

/// `answer`, after a failure of which the next [`available`] asks the chip.
fn forget_after_a_failure<Answer>(
    state: &ChipState,
    answer: Result<Answer, FactorSourceError>,
) -> Result<Answer, FactorSourceError> {
    if answer.is_err() {
        state.present.store(false, Ordering::Release);
    }
    answer
}

/// The results of `question`. After a refusal of a key file the chip must first
/// prove itself with fresh keys and is then asked once more.
fn ask_and_compare(
    chip: &impl ChipCalls,
    question: &Question,
) -> Result<(Halves, HalvesWritten), FactorSourceError> {
    match ask(chip, question) {
        Err(failure) if failure.refuses_the_key() => {}
        answer => return answer.map_err(Failure::error),
    }
    probe(chip).map_err(|_| UNCLASSIFIED)?;
    ask(chip, question).map_err(|failure| {
        if failure.refuses_the_key() {
            KEY_REJECTED
        } else {
            UNCLASSIFIED
        }
    })
}

fn ask(chip: &impl ChipCalls, question: &Question) -> Result<(Halves, HalvesWritten), Failure> {
    let mut halves = zeroed_halves();
    let written = chip.derive(question, &mut halves)?;
    Ok((halves, written))
}

/// A probe is good when each result has 32 bytes that are not all zero.
fn probe(chip: &impl ChipCalls) -> Result<(), Failure> {
    let mut halves = zeroed_halves();
    let written = chip.probe(&mut halves)?;
    if written.ecdh != HALF_LEN || halves.ecdh.bytes() == &[0; HALF_LEN] {
        return Err(Failure::EcdhHalfLength);
    }
    if written.kem != HALF_LEN || halves.kem.bytes() == &[0; HALF_LEN] {
        return Err(Failure::KemHalfLength);
    }
    Ok(())
}

fn zeroed_halves() -> Halves {
    Halves {
        ecdh: LockedBytes::zeroed(),
        kem: LockedBytes::zeroed(),
    }
}

/// Runs `body` on the one worker thread and waits for its answer until
/// `deadline`.
fn on_the_worker<Answer: Send + 'static>(
    state: &'static ChipState,
    deadline: Duration,
    body: impl FnOnce() -> Result<Answer, FactorSourceError> + Send + 'static,
) -> Result<Answer, FactorSourceError> {
    let turn = Turn::take(state).ok_or(BUSY)?;
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name(WORKER_NAME.to_owned())
        .spawn(move || {
            let answer = body();
            // Before the answer, so that the next call of this caller is not refused.
            drop(turn);
            // A failed send means the caller left past the deadline: the answer drops here.
            let _ = sender.send(answer);
        })
        .map_err(|_| UNCLASSIFIED)?;
    receiver
        .recv_timeout(deadline)
        .unwrap_or_else(|error| match error {
            RecvTimeoutError::Timeout => Err(SERVICE_INTERRUPTED),
            RecvTimeoutError::Disconnected => Err(UNCLASSIFIED),
        })
}

#[cfg(test)]
mod tests;
