// SPDX-License-Identifier: AGPL-3.0-only
//! What a verifier learns from every answer of one rotation of the R3 fetch
//! (ADR 0011 section 2.6.5; ADR 0025 section 9.7): [`absorb`] reads each
//! answer once against the list the verifier holds and reports the list the
//! answers leave, whether two verified lists of one version at or above the
//! held list's differ, and whether an answer is at the newest version. Two
//! lists of a version below the held list's say nothing about the current
//! holder and are never compared.
//!
//! Each distinct answer costs at most one signature check, and none is spent
//! before the answer decodes. Answers are read oldest version first, so the
//! join of the newer lists is one chain of `VerifiedDeviceList::verify`; an
//! answer that is not newer than the list reached so far goes through the stale
//! step ([`VerifiedDeviceList::learn_from_stale`]), which teaches tombstones
//! and, at the same version, is the evidence of a fork once both signatures
//! verified.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use super::{StaleListOutcome, VerifiedDeviceList};
use crate::error::RecordError;
use crate::identity_records::{AccountKeys, RecordCodec};
use pigeon_proto::identity_records::DeviceList;

/// What the answers of one rotation left of the list the verifier holds.
pub(crate) struct Absorbed {
    /// The held list joined with every newer verified answer and with every
    /// tombstone a verified answer taught, at the newest version reached.
    pub(crate) joined: VerifiedDeviceList,
    /// Two verified lists of one version at or above the held list's with
    /// different bytes, the held bytes included.
    pub(crate) fork: bool,
    /// A verified answer is at the newest version that the answers and the
    /// held list reach: the held bytes served again, or a newer list.
    pub(crate) newest_answered: bool,
    /// Where the newest answer that joined the held list was asked: the list
    /// whose signed bytes the verifier may keep. `None` when no answer was
    /// newer than the held list.
    pub(crate) newest: Option<usize>,
}

/// One answer that decoded, with where it stood in the rotation.
struct Decoded<'a> {
    version: u64,
    index: usize,
    bytes: &'a [u8],
}

/// The progress of one pass over the answers.
struct Tally {
    joined: VerifiedDeviceList,
    fork: bool,
    /// A verified answer is the held bytes served again or a newer list.
    newest_answered: bool,
    /// Where the newest answer that joined was asked.
    newest: Option<usize>,
    /// An answer that was read without failing (verified, taught, or older and
    /// teaching nothing).
    read: bool,
    /// The failure of each answer that failed, with where it was asked.
    failures: Vec<(usize, RecordError)>,
}

impl Tally {
    fn failed(&mut self, index: usize, error: RecordError) {
        self.failures.push((index, error));
    }
}

/// The failure of the answer asked first among those that failed.
fn first_failure(failures: Vec<(usize, RecordError)>) -> Option<RecordError> {
    failures
        .into_iter()
        .min_by_key(|(index, _)| *index)
        .map(|(_, error)| error)
}

/// Reads every answer of `answers` (in the order asked) against `held`, the
/// list the verifier holds, and `held_bytes`, the signed bytes it was made
/// from. An answer that fails its step (it does not decode, or does not verify)
/// teaches nothing and is skipped.
///
/// # Errors
///
/// The error of the answer asked first when every answer failed its step.
pub(crate) fn absorb(
    answers: &[&[u8]],
    keys: &AccountKeys,
    held: &VerifiedDeviceList,
    held_bytes: &[u8],
) -> Result<Absorbed, RecordError> {
    let mut tally = Tally {
        joined: held.clone(),
        fork: false,
        newest_answered: false,
        newest: None,
        read: false,
        failures: Vec::new(),
    };
    let mut queue = Vec::new();
    for (index, bytes) in distinct(answers) {
        if bytes == held_bytes {
            read_held_bytes(&mut tally, index, bytes, keys, held);
        } else {
            match <DeviceList as RecordCodec>::decode(bytes) {
                Ok(signed) => queue.push(Decoded {
                    version: signed.fields.version,
                    index,
                    bytes,
                }),
                Err(error) => tally.failed(index, error.into()),
            }
        }
    }
    queue.sort_by_key(|answer| (answer.version, answer.index));
    for answer in &queue {
        if answer.version > tally.joined.version {
            read_newer(&mut tally, answer, keys);
        } else {
            read_stale(&mut tally, answer, keys);
        }
    }
    let Tally {
        joined,
        fork,
        newest_answered,
        newest,
        read,
        failures,
    } = tally;
    if !read && let Some(error) = first_failure(failures) {
        return Err(error);
    }
    Ok(Absorbed {
        joined,
        fork,
        newest_answered,
        newest,
    })
}

/// The answers without the repeats of an earlier one, each with where it was
/// asked: identical bytes are read once.
fn distinct<'a>(answers: &[&'a [u8]]) -> Vec<(usize, &'a [u8])> {
    let mut seen: Vec<(usize, &'a [u8])> = Vec::new();
    for (index, bytes) in answers.iter().enumerate() {
        if !seen.iter().any(|(_, earlier)| earlier == bytes) {
            seen.push((index, bytes));
        }
    }
    seen
}

/// The held bytes served again: they verify at the version of the held list
/// or the node served something else under them.
fn read_held_bytes(
    tally: &mut Tally,
    index: usize,
    bytes: &[u8],
    keys: &AccountKeys,
    held: &VerifiedDeviceList,
) {
    match VerifiedDeviceList::verify(bytes, keys, None) {
        Ok(verified) => {
            tally.read = true;
            tally.newest_answered |= verified.version == held.version;
        }
        Err(error) => tally.failed(index, error),
    }
}

/// An answer newer than the list reached so far: it joins that list.
fn read_newer(tally: &mut Tally, answer: &Decoded<'_>, keys: &AccountKeys) {
    match VerifiedDeviceList::verify(answer.bytes, keys, Some(&tally.joined)) {
        Ok(joined) => {
            tally.read = true;
            tally.newest_answered = true;
            tally.newest = Some(answer.index);
            tally.joined = joined;
        }
        Err(error) => tally.failed(answer.index, error),
    }
}

/// An answer not newer than the list reached so far: it teaches the
/// tombstones that list lacks, and is a fork when it is at the version reached
/// and both its signatures verify.
fn read_stale(tally: &mut Tally, answer: &Decoded<'_>, keys: &AccountKeys) {
    let at_the_version_reached = answer.version == tally.joined.version;
    match VerifiedDeviceList::learn_from_stale(answer.bytes, keys, &tally.joined) {
        Ok(StaleListOutcome::Learned(learned)) => {
            tally.read = true;
            tally.fork |= at_the_version_reached;
            tally.joined = learned;
        }
        Ok(StaleListOutcome::NothingNew) => {
            tally.read = true;
            // This outcome checked no signature: a list of the version reached
            // that the account never signed is junk, not a fork.
            if at_the_version_reached
                && VerifiedDeviceList::verify(answer.bytes, keys, None).is_ok()
            {
                tally.fork = true;
            }
        }
        Ok(StaleListOutcome::NotStale) => tally.failed(answer.index, RecordError::Internal),
        Err(error) => tally.failed(answer.index, error),
    }
}

#[cfg(test)]
mod tests;
