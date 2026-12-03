// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the rotation rounds (ADR 0021 section 2.6, "When the rotation runs"; spec section
//! 4.5.7, "Rules of the pending mark") and the invariants of a schedule, on values, with a
//! scripted time and a scripted draw. A [`Record`] stands in for the store: it holds the
//! schedules, gives each read its own bytes and applies a verdict only against the bytes it was
//! decided from.

use std::{cell::RefCell, collections::BTreeMap, convert::Infallible};

use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_proto::identity_records::{MAX_DEVICE_ENTRIES, MAX_NETWORKS, NetworkId};

use super::{
    DueRound, KEY_LEN, KeySet, MIN_LINKED_VERSION, MailboxSchedule, Round, RoundParts, RoundRead,
    RoundRefusal, RoundTime, RoundVerdict, ScheduleMalformed, Transition, complete, due, join,
    link,
};

mod debug_text;
mod due_rules;
mod invariants;
mod join_rules;
mod link_and_complete;

/// The most the setting lets a rotation wait: 48 hours, in whole seconds.
const MAXIMUM: u64 = 172_800;

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

fn sorted_keys(count: usize) -> Vec<DeviceAuthPublicKey> {
    let mut keys: Vec<_> = (0..count).map(|_| key()).collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys
}

fn set_of(keys: &[DeviceAuthPublicKey]) -> KeySet {
    keys.iter().map(|key| (key.serialize(), *key)).collect()
}

fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

fn parts(written_at: u64, deadline: u64, sealed: bool, keys: &[DeviceAuthPublicKey]) -> RoundParts {
    RoundParts {
        written_at,
        deadline,
        sealed,
        rotated_version: None,
        keys: set_of(keys),
    }
}

/// A sealed round linked to the registration version `version`.
fn linked(
    written_at: u64,
    deadline: u64,
    version: u64,
    keys: &[DeviceAuthPublicKey],
) -> RoundParts {
    RoundParts {
        rotated_version: Some(version),
        ..parts(written_at, deadline, true, keys)
    }
}

fn round(written_at: u64, deadline: u64, sealed: bool, keys: &[DeviceAuthPublicKey]) -> Round {
    Round::from(parts(written_at, deadline, sealed, keys))
}

fn schedule(rotated_for: &[DeviceAuthPublicKey], rounds: Vec<RoundParts>) -> MailboxSchedule {
    MailboxSchedule::from_parts(set_of(rotated_for), rounds).unwrap()
}

/// The record of the store, in memory: the generation stands for its bytes.
struct Record {
    schedules: BTreeMap<NetworkId, MailboxSchedule>,
    generation: Option<u32>,
}

impl Record {
    fn absent() -> Self {
        Self {
            schedules: BTreeMap::new(),
            generation: None,
        }
    }

    fn of(schedules: Vec<(NetworkId, MailboxSchedule)>) -> Self {
        Self {
            schedules: schedules.into_iter().collect(),
            generation: Some(0),
        }
    }

    fn bytes(&self) -> Option<Vec<u8>> {
        self.generation
            .map(|generation| generation.to_be_bytes().to_vec())
    }

    fn read(&self) -> RoundRead {
        match self.bytes() {
            None => RoundRead::absent(),
            Some(bytes) => {
                RoundRead::stored(bytes, |_| Ok::<_, Infallible>(self.schedules.clone())).unwrap()
            }
        }
    }

    /// The store's compare-and-swap: only the subjects change, and only when the verdict was
    /// decided from the bytes the record holds now.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the verdict is consumed, as the store consumes it"
    )]
    fn apply(&mut self, verdict: RoundVerdict) {
        assert_eq!(
            verdict.read_bytes(),
            self.bytes().as_deref(),
            "decided from other bytes"
        );
        for (network, next) in verdict.next_schedules() {
            self.schedules.insert(network.clone(), next.clone());
        }
        self.generation = Some(self.generation.map_or(0, |generation| generation + 1));
    }

    fn schedule(&self, name: &[u8]) -> &MailboxSchedule {
        self.schedules.get(&network(name)).unwrap()
    }
}

/// A draw that answers `deadline` for every mailbox and records the mailboxes it was asked for.
struct Draw {
    deadline: u64,
    asked: RefCell<Vec<NetworkId>>,
}

impl Draw {
    const fn answering(deadline: u64) -> Self {
        Self {
            deadline,
            asked: RefCell::new(Vec::new()),
        }
    }

    fn ask(&self, network: &NetworkId) -> u64 {
        self.asked.borrow_mut().push(network.clone());
        self.deadline
    }

    fn calls(&self) -> usize {
        self.asked.borrow().len()
    }
}

/// `join` at `now` with a draw that answers `deadline`: the verdict and the draw.
fn join_at(
    record: &Record,
    keys: &[DeviceAuthPublicKey],
    mailboxes: &[NetworkId],
    now: u64,
    deadline: u64,
) -> (Option<RoundVerdict>, Draw) {
    let draw = Draw::answering(deadline);
    let verdict = join(
        &record.read(),
        keys,
        mailboxes,
        RoundTime {
            now,
            maximum: MAXIMUM,
        },
        |network| Ok::<_, RoundRefusal>(draw.ask(network)),
    )
    .unwrap();
    (verdict, draw)
}

/// `due` at `now`: the verdict is applied and the handles are returned.
fn due_at(record: &mut Record, mailboxes: &[NetworkId], now: u64) -> Vec<DueRound> {
    let (verdict, handles) = due(
        &record.read(),
        mailboxes,
        RoundTime {
            now,
            maximum: MAXIMUM,
        },
    )
    .unwrap();
    if let Some(verdict) = verdict {
        record.apply(verdict);
    }
    handles
}

#[test]
fn the_stored_key_width_is_the_serialized_width_of_a_device_key() {
    assert_eq!(key().serialize().len(), KEY_LEN);
}
