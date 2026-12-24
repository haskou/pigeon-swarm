// SPDX-License-Identifier: AGPL-3.0-only
//! A far-future `published_at` that one node held must not lock the account's later steps or
//! its rename limit (spec 3.6.4, bound of `published_at`, and 3.6.5). The honest node is a
//! double whose time answer comes from the real entry check at its own clock; the tests of the
//! withdrawals share it.

use std::collections::VecDeque;

use pigeon_crypto::identity_records::handle_entry::{
    HandleEntryContext, HandleEntryError, HandleEntryRules, PendingHandleEntry,
};
use pigeon_proto::directory::HandleRefusedStep;
use pigeon_proto::handle_entry::{HANDLE_ENTRY_LIFETIME_SECONDS, SignedHandleEntry};

use super::*;

const YEARS: u64 = 3 * 365 * DAY;
const STATE_2: PublicationState = PublicationState::FullHandleOnly;
const STATE_3: PublicationState = PublicationState::FindableByName;

/// What an honest node holds under one key.
struct Held {
    version: u64,
    published_at: u64,
    record: Vec<u8>,
}

/// A node with a right clock: it refuses a time ahead of its clock by more than the skew or past
/// the lifetime of an entry, a version or a time below the live record it holds under the key,
/// and takes the rest. Its reads serve the live records.
pub(super) struct HonestNode {
    pub(super) clock: u64,
    rules: HandleEntryRules,
    held: Vec<(IndexKind, [u8; 32], Held)>,
    pub(super) sent: Vec<(IndexKind, [u8; 32], Vec<u8>)>,
    /// What the next publishes come to before the node decides anything: a request that is lost
    /// (`None`), or an answer that stores nothing.
    pub(super) script: VecDeque<Option<HandlePublishOutcome>>,
    /// Every read fails.
    pub(super) reads_fail: bool,
}

impl HonestNode {
    pub(super) fn at(clock: u64) -> Self {
        Self {
            clock,
            rules: UsernameConfig::standard().unwrap().rules(),
            held: Vec::new(),
            sent: Vec::new(),
            script: VecDeque::new(),
            reads_fail: false,
        }
    }

    /// Puts `record` under `key` as another device of the account published it.
    pub(super) fn plant(&mut self, kind: IndexKind, key: [u8; 32], record: Vec<u8>) {
        let fields = SignedHandleEntry::decode(&record).unwrap().fields;
        self.held
            .retain(|(held_kind, held, _)| (*held_kind, *held) != (kind, key));
        self.held.push((
            kind,
            key,
            Held {
                version: fields.version,
                published_at: fields.published_at,
                record,
            },
        ));
    }

    /// The records the node serves under `key`: the ones that did not expire.
    pub(super) fn live(&self, kind: IndexKind, key: [u8; 32]) -> Vec<Vec<u8>> {
        self.held
            .iter()
            .filter(|(held_kind, held, _)| (*held_kind, *held) == (kind, key))
            .filter(|(_, _, held)| held.published_at + HANDLE_ENTRY_LIFETIME_SECONDS >= self.clock)
            .map(|(_, _, held)| held.record.clone())
            .collect()
    }

    fn read(&self, kind: IndexKind, key: [u8; 32]) -> Result<Vec<Vec<u8>>, TransportError> {
        if self.reads_fail {
            Err(TransportError::UnexpectedResponse)
        } else {
            Ok(self.live(kind, key))
        }
    }

    fn answer(
        &mut self,
        kind: IndexKind,
        network: &NetworkId,
        index_key: [u8; 32],
        record: &[u8],
    ) -> HandlePublishOutcome {
        let received = HandleIndexKey::received(kind, index_key);
        let context = HandleEntryContext {
            network_id: network,
            received_under: &received,
            now: self.clock,
        };
        let pending = match PendingHandleEntry::check(record, &self.rules, &context) {
            Ok(pending) => pending,
            Err(HandleEntryError::PublishedInFuture | HandleEntryError::Expired) => {
                return HandlePublishOutcome::Refused(HandleRefusedStep::Time);
            }
            Err(error) => panic!("an honest record failed the check: {error:?}"),
        };
        // An expired record holds no slot.
        let clock = self.clock;
        self.held
            .retain(|(_, _, held)| held.published_at + HANDLE_ENTRY_LIFETIME_SECONDS >= clock);
        let slot = self
            .held
            .iter()
            .position(|(held_kind, key, _)| *held_kind == kind && *key == index_key);
        if let Some(at) = slot {
            let held = &self.held[at].2;
            if held.record == record {
                return HandlePublishOutcome::AlreadyHeld {
                    version: held.version,
                };
            }
            if pending.version() <= held.version || pending.published_at() < held.published_at {
                return HandlePublishOutcome::Stale {
                    current: held.version,
                };
            }
            self.held.remove(at);
        }
        self.held.push((
            kind,
            index_key,
            Held {
                version: pending.version(),
                published_at: pending.published_at(),
                record: record.to_vec(),
            },
        ));
        HandlePublishOutcome::Stored {
            version: pending.version(),
        }
    }
}

impl UsernameNode for HonestNode {
    fn publish_handle(
        &mut self,
        kind: IndexKind,
        network: &NetworkId,
        index_key: [u8; 32],
        record: &[u8],
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<HandlePublishOutcome, TransportError>> + Send {
        let answer = match self.script.pop_front() {
            Some(None) => Err(TransportError::UnexpectedResponse),
            scripted => {
                self.sent.push((kind, index_key, record.to_vec()));
                Ok(scripted
                    .flatten()
                    .unwrap_or_else(|| self.answer(kind, network, index_key, record)))
            }
        };
        std::future::ready(answer)
    }

    fn lookup_handle(
        &mut self,
        _network: &NetworkId,
        index_key: [u8; 32],
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(self.read(IndexKind::FullHandle, index_key))
    }

    fn search_handles(
        &mut self,
        _network: &NetworkId,
        name_key: [u8; 32],
        _after: Option<[u8; 32]>,
    ) -> impl Future<Output = Result<HandlesPage, TransportError>> + Send {
        std::future::ready(
            self.read(IndexKind::Name, name_key)
                .map(|records| HandlesPage {
                    records,
                    next_after: None,
                    key_capacity: 32,
                }),
        )
    }
}

/// The `published_at` of the record of each send in `sent`, after the first `from` ones.
fn times_sent(sent: &[(IndexKind, [u8; 32], Vec<u8>)], from: usize) -> Vec<u64> {
    sent[from..]
        .iter()
        .map(|(_, _, record)| {
            SignedHandleEntry::decode(record)
                .unwrap()
                .fields
                .published_at
        })
        .collect()
}

/// Writes an own record of `alice` in state 2 whose last held time is `floor`.
fn store_floor(scene: &Scene, floor: u64) {
    let kept = OwnHandle::new(Some(settled("alice", STATE_2)), Some(NOW), 1, None)
        .with_last_published_at(floor);
    own_handles::replace(&scene.profile.database, &network(), None, &kept).unwrap();
}

/// The `published_at` the next record carries when the store holds `floor` and the clock is
/// `NOW`.
fn next_record_with_floor(scene: &Scene, floor: u64) -> u64 {
    store_floor(scene, floor);
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    times_sent(&node.sent, 0)[0]
}

#[test]
fn a_far_future_record_one_node_held_does_not_lock_a_withdrawal_on_honest_nodes() {
    let scene = Scene::new();
    let mut honest = HonestNode::at(NOW);
    block_on(scene.publish(&mut honest, &wanted("alice", STATE_2))).unwrap();
    // A clock pushed ahead and a node that takes whatever it is sent.
    scene.move_clock(YEARS);
    let mut other = Node::default();
    block_on(scene.publish(&mut other, &wanted("alice", STATE_3))).unwrap();
    assert_eq!(scene.own().unwrap().last_published_at(), NOW + YEARS);
    // The clock is right again, and so is the clock of the honest node.
    scene.clock.set_back(Duration::from_secs(YEARS - DAY));
    honest.clock = NOW + DAY;
    let before = honest.sent.len();
    let outcome = block_on(scene.publish(
        &mut honest,
        &wanted("alice", PublicationState::NotPublished),
    ))
    .unwrap();
    assert_eq!(
        outcome,
        UsernameOutcome::Published {
            results: vec![
                KeyOutcome {
                    kind: IndexKind::FullHandle,
                    outcome: HandlePublishOutcome::Stored { version: 3 }
                },
                KeyOutcome {
                    kind: IndexKind::Name,
                    outcome: HandlePublishOutcome::Stored { version: 3 }
                },
            ]
        }
    );
    assert_eq!(times_sent(&honest.sent, before), vec![NOW + DAY; 2]);
    assert_eq!(scene.own().unwrap().last_published_at(), NOW + DAY);
}

#[test]
fn a_rename_after_a_far_future_name_is_allowed_and_held_on_honest_nodes() {
    let scene = Scene::new();
    let mut honest = HonestNode::at(NOW);
    block_on(scene.publish(&mut honest, &wanted("alice", STATE_2))).unwrap();
    scene.move_clock(YEARS);
    let mut other = Node::default();
    block_on(scene.publish(&mut other, &wanted("bobby", STATE_2))).unwrap();
    assert_eq!(scene.own().unwrap().name_published_at(), Some(NOW + YEARS));
    scene.clock.set_back(Duration::from_secs(YEARS - 2 * DAY));
    honest.clock = NOW + 2 * DAY;
    let before = honest.sent.len();
    let outcome = block_on(scene.publish(&mut honest, &wanted("carol", STATE_2)));
    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(times_sent(&honest.sent, before), vec![NOW + 2 * DAY; 2]);
    assert_eq!(
        honest.held.len(),
        3,
        "alice, bobby and carol, each under one key"
    );
    let kept = scene.own().unwrap();
    assert_eq!(kept.name_published_at(), Some(NOW + 2 * DAY));
    assert_eq!(*kept.current().unwrap().name(), name("carol"));
}

#[test]
fn the_bound_is_the_skew_of_the_client_config() {
    for (skew, floor, at) in [
        (300, NOW + 300, NOW + 300),
        (300, NOW + 301, NOW),
        (60, NOW + 61, NOW),
        (60, NOW + 60, NOW + 60),
        (3_600, NOW + 3_600, NOW + 3_600),
        (3_600, NOW + 3_601, NOW),
    ] {
        let mut scene = Scene::new();
        scene.config = UsernameConfig::new(DEFAULT_RESERVED_HANDLE_NAMES, skew).unwrap();
        assert_eq!(
            next_record_with_floor(&scene, floor),
            at,
            "{floor} at {skew}"
        );
    }
}

#[test]
fn a_clock_behind_by_more_than_the_skew_signs_at_the_clock_and_not_at_the_held_time() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("alice", STATE_2))).unwrap();
    scene.clock.set_back(Duration::from_secs(3_600));
    block_on(scene.publish(&mut node, &wanted("alice", STATE_3))).unwrap();
    assert_eq!(times_sent(&node.sent, 1), vec![NOW - 3_600]);
    assert_eq!(scene.own().unwrap().last_published_at(), NOW - 3_600);
}
