// SPDX-License-Identifier: AGPL-3.0-only
//! The refill of the one-time prekey pool (spec 3.2, "Prekey refresh"; ADR 0014
//! sections 2.6 and 2.8): the top-up to the room under the cap, the order of
//! the writes around the send, the batch sequence of each node and the merge.
//! What the node answers is in `answers`. A real profile, real libsignal keys
//! and a real signed batch; the double replaces the node's transport and pool.

use std::{
    collections::VecDeque,
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};

use pigeon_core::registration::{FIRST_VERSION, custody::Ledger, resign::SignedFloor};
use pigeon_crypto::{
    error::CryptoError,
    prekey_batch::generate_one_time_prekeys,
    prekeys::{
        MAX_HELD_ONE_TIME_PREKEYS, MAX_PREKEY_ID, generate_static_prekeys_with_registration_id,
    },
};
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, ErrorCode};
use pigeon_proto::{directory::PrekeyBatch, identity_records::NetworkId};
use pigeon_store::{
    batch_sequence,
    error::{BatchSequenceError, StoreError},
    key_files::PlatformFiles,
    prekey_ids::UsedPrekeyIds,
};

use super::{
    MAX_ONE_TIME_PREKEYS_PER_PUBLISH, RefillError, Refilled, merge, merge_refusal,
    sequence::next_sequence,
};
use crate::profile::prekeys::planted::wipe_what_is_due;
use crate::{
    directory::{DirectoryClient, PrekeyReceipt},
    error::TransportError,
    hook_slot::{self, Armed, Hook, HookSlot},
    port::{DirectoryNode, ViaClient},
    profile::{
        Profile,
        environment::Environment,
        pending_publication::{
            PublicationState,
            custody::StoredLedger,
            new_batch::{BatchFor, signed_new_batch},
            retired::StoredRetired,
            signed_floor::StoredFloor,
            tests::publication,
        },
    },
};

mod answers;
mod ended;
mod malformed;
mod networks;
mod reoffer;

const PASSWORD: &[u8] = b"prekey refill test password";
const PEER: &[u8] = b"a refilled node";
/// The network the devices of these tests open.
const PUBLIC: &[u8] = b"public";

fn public() -> NetworkId {
    crate::test_network::network(PUBLIC)
}
/// A Unix time in 2026: the time of the first batch of a device in these tests.
const START: u64 = 1_790_000_000;

thread_local! {
    /// What runs between reading the highest sequence and recording the next
    /// (see `between_read_and_record`); empty unless a test sets it.
    static BETWEEN_READ_AND_RECORD: HookSlot<Hook> = const { hook_slot::empty() };
    /// What runs between reading the held set and replacing it (see
    /// `between_read_and_replace`); empty unless a test sets it.
    static BETWEEN_READ_AND_REPLACE: HookSlot<Hook> = const { hook_slot::empty() };
    /// What runs when the double of the node has a batch and has not answered it
    /// yet; empty unless a test sets it.
    static BEFORE_ANSWER: HookSlot<Hook> = const { hook_slot::empty() };
}

/// Runs the hook of this test, if it set one.
pub(super) fn run_between_read_and_record_hook() {
    hook_slot::run(&BETWEEN_READ_AND_RECORD, |hook| hook());
}

/// Runs the hook of this test, if it set one.
pub(super) fn run_between_read_and_replace_hook() {
    hook_slot::run(&BETWEEN_READ_AND_REPLACE, |hook| hook());
}

/// Runs the hook of this test, if it set one.
fn run_before_answer_hook() {
    hook_slot::run(&BEFORE_ANSWER, |hook| hook());
}

fn set_before_answer(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BEFORE_ANSWER, Box::new(hook))
}

fn set_between_read_and_record(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BETWEEN_READ_AND_RECORD, Box::new(hook))
}

fn set_between_read_and_replace(hook: impl FnMut() + 'static) -> Armed<Hook> {
    hook_slot::arm(&BETWEEN_READ_AND_REPLACE, Box::new(hook))
}

fn seed_bytes() -> &'static [u8; 64] {
    pigeon_crypto::mothers::provisioning_a()
}

/// A profile file on disk, the profile open on it and the wall clock it reads.
struct Device {
    directory: tempfile::TempDir,
    profile: Profile,
    /// The ids of the first batch, in the order the node hands them out.
    first_batch: Vec<u32>,
}

impl Device {
    fn open(directory: tempfile::TempDir, at: u64, first_batch: Vec<u32>) -> Self {
        let profile = Profile::open_in(
            &directory.path().join("profile.db"),
            PASSWORD,
            &crate::test_support::seed::from_provisioning(seed_bytes()).unwrap(),
            &PlatformFiles,
            &Environment::for_open().with_wall_clock(ManualClock::at_unix_secs(at).wall_clock()),
        )
        .unwrap();
        Self {
            directory,
            profile,
            first_batch,
        }
    }

    /// A profile that holds no private prekeys, at the time [`START`].
    fn empty() -> Self {
        Self::open(tempfile::tempdir().unwrap(), START, Vec::new())
    }

    /// A profile that signed a first batch of `count` keys for [`PEER`], kept
    /// its private halves and was answered that the node holds them all.
    fn published(count: usize) -> Self {
        let device = Self::published_unattributed(count);
        device
            .profile
            .settle(|state| state.attribute(PEER, PUBLIC))
            .unwrap();
        device
    }

    /// As [`Self::published`], but no step ever sent [`PEER`] a batch: its ledger
    /// entry belongs to no network.
    fn published_unattributed(count: usize) -> Self {
        Self::published_answered(count, 0)
    }

    /// As [`Self::published_unattributed`], but the node reported that it did not
    /// add the last `rejected` keys of the batch.
    fn published_answered(count: usize, rejected: usize) -> Self {
        let mut device = Self::empty();
        device.first_batch = keep_published_batch(&device.profile, count, rejected);
        device
    }

    fn path(&self) -> std::path::PathBuf {
        self.directory.path().join("profile.db")
    }

    /// Another handle on the file, the way another process holds it.
    fn restarted(&self) -> Profile {
        Profile::sharing_the_file(|| Profile::open_or_create(&self.path(), PASSWORD, seed_bytes()))
            .unwrap()
    }

    /// The app started again at the Unix second `at`.
    fn reopened_at(self, at: u64) -> Self {
        let Self {
            directory,
            profile,
            first_batch,
        } = self;
        drop(profile);
        Self::open(directory, at, first_batch)
    }

    /// The app started again at `at`, with a round that read every queue to the
    /// end: the wipe of what is due, then the step after the refills, which
    /// stamps the silent nodes.
    fn settled_at(self, at: u64) -> Self {
        let device = self.reopened_at(at);
        wipe_what_is_due(&device.profile);
        device
            .profile
            .settle_prekey_custody(&public(), true)
            .unwrap();
        device
    }

    fn held(&self) -> Vec<u32> {
        held_ids(&self.profile)
    }

    fn highest_sent(&self, node_peer_id: &[u8]) -> Option<u64> {
        batch_sequence::highest_sent(&self.profile.database, node_peer_id).unwrap()
    }

    fn signed_floor(&self) -> SignedFloor {
        StoredFloor::read(&self.profile).unwrap().floor
    }

    /// The custody ledger, pruned to the held keys.
    fn ledger(&self) -> Ledger {
        ledger_of(&self.profile)
    }

    /// The keys the ledger holds back for [`PEER`] and the sequence they are
    /// listed as of.
    fn listed(&self) -> Option<(u64, Vec<u32>)> {
        self.ledger()
            .listed(PEER)
            .map(|list| (list.sequence, list.ids.clone()))
    }

    /// How many ids this profile ever drew (`prekey.used.v1`).
    fn used_ids(&self) -> usize {
        UsedPrekeyIds::load(&self.profile.database).unwrap().len()
    }

    /// The ids that were retired with the stamp `stamp`.
    fn retired_at(&self, stamp: u64) -> Vec<u32> {
        self.retired()
            .into_iter()
            .filter(|&(_, at)| at == stamp)
            .map(|(id, _)| id)
            .collect()
    }

    /// The signed batch the ledger keeps to send again to [`PEER`].
    fn kept_unconfirmed(&self) -> Option<PrekeyBatch> {
        self.ledger()
            .unconfirmed(PEER)
            .and_then(|kept| kept.signed.clone())
    }

    /// The retired one-time keys and their stamps.
    fn retired(&self) -> Vec<(u32, u64)> {
        retired_entries(&self.profile)
    }
}

/// Signs a first batch of `count` keys for [`PEER`], keeps its private halves in
/// `profile` with the signed counter of that batch, and records the answer that
/// the node did not add the last `rejected` keys; returns the ids in the order
/// of the batch.
fn keep_published_batch(profile: &Profile, count: usize, rejected: usize) -> Vec<u32> {
    let identity = crate::test_support::seed::from_provisioning(seed_bytes())
        .unwrap()
        .identity()
        .unwrap();
    let (_public, mut private) = generate_static_prekeys_with_registration_id(
        &identity,
        profile.device_id().to_crypto(),
        profile.signer().registration_id(),
        &SystemClock,
    )
    .unwrap();
    let first = BatchFor {
        node_peer_id: PEER,
        count,
        sequence: FIRST_VERSION,
    };
    let (batch, secrets) = signed_new_batch(profile, &first, 0).unwrap();
    private.add_one_time_prekeys(secrets).unwrap();
    profile.keep_first_keys(&private, PEER, &batch).unwrap();
    profile.plant_first_counter().unwrap();
    let receipt = PrekeyReceipt {
        stored: u32::try_from(count - rejected).unwrap(),
        rejected: u32::try_from(rejected).unwrap(),
    };
    profile
        .confirm_published_batch(PEER, &batch, receipt)
        .unwrap();
    ids_of(&batch)
}

/// Plants in `profile`, which holds no private prekeys, a first batch of
/// `count` keys that a node of the public network took at the time of the
/// profile's wall clock; the receiver tests read what the custody step does to
/// it through [`ledgered_ids`] and [`retired_ids`].
pub(crate) fn plant_published_node(profile: &Profile, count: usize) -> Vec<u32> {
    let ids = keep_published_batch(profile, count, 0);
    profile
        .settle(|state| state.attribute(PEER, PUBLIC))
        .unwrap();
    ids
}

/// The ids the custody ledger of `profile` still holds back for nodes.
pub(crate) fn ledgered_ids(profile: &Profile) -> Vec<u32> {
    sorted(ledger_of(profile).all_ids())
}

/// The ids on the retired list of `profile`, in id order.
pub(crate) fn retired_ids(profile: &Profile) -> Vec<u32> {
    sorted(
        retired_entries(profile)
            .into_iter()
            .map(|(id, _)| id)
            .collect(),
    )
}

/// Whether the batch of `profile` that has no answer of the node `peer_id` yet is marked as sent
/// before; `None` without such a batch.
pub(crate) fn is_marked_resent(profile: &Profile, peer_id: &[u8]) -> Option<bool> {
    let ledger = ledger_of(profile);
    ledger.unconfirmed(peer_id).map(|batch| batch.resent)
}

fn held_ids(profile: &Profile) -> Vec<u32> {
    sorted(profile.held_one_time_prekey_ids().unwrap())
}

/// The custody ledger of `profile`, pruned to the held keys.
fn ledger_of(profile: &Profile) -> Ledger {
    StoredLedger::read(&profile.database, &held_ids(profile))
        .unwrap()
        .ledger
}

/// The retired one-time keys of `profile` and their stamps.
fn retired_entries(profile: &Profile) -> Vec<(u32, u64)> {
    StoredRetired::read(&profile.database)
        .unwrap()
        .list
        .entries()
        .iter()
        .map(|entry| (entry.id, entry.stamp))
        .collect()
}

fn sorted(mut ids: Vec<u32>) -> Vec<u32> {
    ids.sort_unstable();
    ids
}

fn ids_of(batch: &PrekeyBatch) -> Vec<u32> {
    batch.one_time_prekeys.iter().map(|key| key.id).collect()
}

/// What the double answers to a batch.
#[derive(Clone, Copy)]
enum Answer {
    /// Stores the keys that fit under `max_pool`, in order, as a node does.
    Store,
    /// Refuses with the code.
    Refuse(ErrorCode),
    /// Answers `STALE` with this floor.
    Stale(u64),
    /// The request times out: nothing is known of what the node did.
    TimedOut,
    /// An answer of another kind than the one a publication gets.
    Unexpected,
    /// Reports these numbers whatever the batch held.
    Report { stored: u32, rejected: u32 },
    /// Adds none of the keys: reports the pool as it was and every key of the
    /// batch as rejected.
    RejectsAll,
}

/// A node's directory connection with a pool: it keeps the batches it was sent.
/// Stays a hand double: it stores the batches it is sent and counts the pool they
/// fill, which `Mesh` does not keep.
struct PoolNode {
    peer_id: Vec<u8>,
    pool: u32,
    max_pool: u32,
    /// The answers of the next requests, one each.
    script: VecDeque<Answer>,
    /// The answer once the script is used.
    answer: Answer,
    /// The answer never comes: the request is pending when polled.
    suspended: bool,
    batches: Vec<PrekeyBatch>,
}

impl PoolNode {
    /// A node of `pool` keys that stores what fits and answers as it should.
    fn holding(pool: u32) -> Self {
        Self::at(PEER, pool)
    }

    fn at(peer_id: &[u8], pool: u32) -> Self {
        Self {
            peer_id: peer_id.to_vec(),
            pool,
            max_pool: u32::try_from(MAX_HELD_ONE_TIME_PREKEYS).unwrap(),
            script: VecDeque::new(),
            answer: Answer::Store,
            suspended: false,
            batches: Vec::new(),
        }
    }

    /// A node of `pool` keys that gives each of `script` as an answer, then
    /// stores as it should.
    fn scripted(pool: u32, script: &[Answer]) -> Self {
        Self {
            script: script.iter().copied().collect(),
            ..Self::holding(pool)
        }
    }

    /// A node of `pool` keys that always gives `answer`.
    fn answering(pool: u32, answer: Answer) -> Self {
        Self {
            answer,
            ..Self::holding(pool)
        }
    }

    fn answer_batch(&mut self, batch: PrekeyBatch) -> Result<DirectoryResponse, TransportError> {
        let sent = u32::try_from(batch.one_time_prekeys.len()).unwrap();
        self.batches.push(batch);
        run_before_answer_hook();
        match self.script.pop_front().unwrap_or(self.answer) {
            Answer::Store => {
                let stored = sent.min(self.max_pool.saturating_sub(self.pool));
                self.pool += stored;
                Ok(DirectoryResponse::PublishPrekeys {
                    stored: self.pool,
                    rejected: sent - stored,
                })
            }
            Answer::Refuse(code) => Ok(DirectoryResponse::error(code)),
            Answer::Stale(current) => Ok(DirectoryResponse::stale(current)),
            Answer::TimedOut => Err(TransportError::TimedOut),
            Answer::Unexpected => Err(TransportError::UnexpectedResponse),
            Answer::Report { stored, rejected } => {
                Ok(DirectoryResponse::PublishPrekeys { stored, rejected })
            }
            Answer::RejectsAll => Ok(DirectoryResponse::PublishPrekeys {
                stored: self.pool,
                rejected: sent,
            }),
        }
    }
}

impl DirectoryNode for PoolNode {
    fn node_peer_id(&self) -> Vec<u8> {
        self.peer_id.clone()
    }

    fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> impl Future<Output = Result<DirectoryResponse, TransportError>> + Send {
        let result = match request {
            DirectoryRequest::PublishPrekeys(batch) => self.answer_batch(*batch),
            DirectoryRequest::PublishRecord { .. }
            | DirectoryRequest::FetchRecord { .. }
            | DirectoryRequest::PublishBundle(_)
            | DirectoryRequest::FetchBundle { .. }
            | DirectoryRequest::PublishHandle { .. }
            | DirectoryRequest::LookupHandle { .. }
            | DirectoryRequest::SearchHandles { .. }
            | DirectoryRequest::ProveAccess(_)
            | DirectoryRequest::OpenNetwork { .. }
            | DirectoryRequest::UnreadableOpenNetwork(_)
            | DirectoryRequest::Unreadable(_) => Err(TransportError::UnexpectedResponse),
        };
        let suspended = self.suspended;
        async move {
            if suspended {
                std::future::pending::<()>().await;
            }
            result
        }
    }
}

/// Runs a refill of `profile` at `node` and hands the node back.
async fn refill(profile: &Profile, node: PoolNode) -> (Result<Refilled, RefillError>, PoolNode) {
    let mut directory = DirectoryClient::new(node);
    let outcome = profile.refill_for_tests(&public(), &mut directory).await;
    (outcome.result, directory.into_node())
}

/// Takes `ids` out of the held set, as the first messages that spend them would.
fn spend(profile: &Profile, ids: &[u32]) {
    profile.settle(|state| state.drop_keys(ids)).unwrap();
}

// ---- the room under the cap ------------------------------------------------

#[tokio::test]
async fn a_device_holding_60_keys_publishes_40_new_ones_and_holds_100() {
    let device = Device::published(60);
    let before = device.held();

    let (outcome, node) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(
        outcome.unwrap(),
        Refilled {
            keys: 40,
            receipt: PrekeyReceipt {
                stored: 100,
                rejected: 0
            }
        }
    );
    let published = ids_of(&node.batches[0]);
    assert_eq!(published.len(), 40);
    assert_eq!(
        device.held(),
        sorted([before, published].concat()),
        "the held set is the old keys and the new ones"
    );
    assert_eq!(
        sorted(device.ledger().all_ids()),
        device.held(),
        "the ledger holds every held key"
    );
    assert!(
        device.kept_unconfirmed().is_none(),
        "the answer confirmed it"
    );
}

#[tokio::test]
async fn a_device_holding_nothing_gets_a_full_batch_of_100() {
    let device = Device::published(0);

    let (outcome, node) = refill(&device.profile, PoolNode::holding(0)).await;

    assert_eq!(outcome.unwrap().keys, 100);
    assert_eq!(node.batches[0].one_time_prekeys.len(), 100);
    assert_eq!(device.held().len(), MAX_HELD_ONE_TIME_PREKEYS);
}

#[tokio::test]
async fn the_batch_is_for_this_device_of_this_account() {
    let device = Device::published(10);

    let (_, node) = refill(&device.profile, PoolNode::holding(10)).await;

    let batch = &node.batches[0];
    assert_eq!(batch.device_id, device.profile.device_id().get());
    assert_eq!(batch.account_id, *device.profile.account_id.as_bytes());
}

#[tokio::test]
async fn the_new_ids_are_random_unused_distinct_and_recorded_as_used() {
    let device = Device::published(60);
    let before = device.held();

    let (_, node) = refill(&device.profile, PoolNode::holding(60)).await;

    let published = ids_of(&node.batches[0]);
    let used = device.profile.used_prekey_ids().unwrap();
    for id in &published {
        assert!((1..=MAX_PREKEY_ID).contains(id), "id {id} is in range");
        assert!(!before.contains(id), "id {id} was held before");
        assert!(used.contains(*id), "id {id} is recorded as used");
    }
    let mut distinct = sorted(published.clone());
    distinct.dedup();
    assert_eq!(distinct.len(), published.len(), "no id is repeated");
    assert_ne!(
        published,
        (published[0]..).take(published.len()).collect::<Vec<_>>(),
        "ids are never a run of consecutive numbers"
    );
}

#[tokio::test]
async fn a_device_that_holds_the_most_sends_a_batch_of_no_keys() {
    let device = Device::published(MAX_HELD_ONE_TIME_PREKEYS);
    let before = device.held();

    let (outcome, node) = refill(&device.profile, PoolNode::holding(100)).await;

    assert_eq!(
        outcome.unwrap(),
        Refilled {
            keys: 0,
            receipt: PrekeyReceipt {
                stored: 100,
                rejected: 0
            }
        }
    );
    assert_eq!(node.batches.len(), 1, "the status query is sent");
    assert_eq!(node.batches[0].one_time_prekeys.len(), 0);
    assert_eq!(
        node.batches[0].sequence, 2,
        "and signed above the first batch"
    );
    assert_eq!(device.held(), before, "nothing is deleted to make room");
    assert_eq!(device.highest_sent(PEER), Some(2));
    assert_eq!(device.signed_floor().batch_sequence, 2);
    assert!(
        device.kept_unconfirmed().is_none(),
        "a batch of no key has no entry"
    );
}

#[tokio::test]
async fn a_profile_that_holds_no_private_prekeys_is_refused() {
    let device = Device::empty();

    let (outcome, node) = refill(&device.profile, PoolNode::holding(0)).await;

    assert!(matches!(outcome, Err(RefillError::NoHeldPrekeys)));
    assert_eq!(node.batches.len(), 0, "no request left");
}

#[tokio::test]
async fn a_publication_in_progress_is_refused_before_anything_is_signed() {
    let device = Device::empty();
    let (pending, private) = publication(&device.profile);
    device.profile.keep_pending_publication(&pending).unwrap();
    device.profile.keep_private_prekeys(&private).unwrap();
    assert!(matches!(
        device.profile.publication_state().unwrap(),
        PublicationState::Interrupted(_)
    ));
    let before = device.held();

    let (outcome, node) = refill(&device.profile, PoolNode::holding(0)).await;

    assert!(matches!(outcome, Err(RefillError::PublicationInProgress)));
    assert_eq!(node.batches.len(), 0, "no request left");
    assert_eq!(device.held(), before);
    assert_eq!(device.highest_sent(PEER), None);
}

// ---- the order of the writes around the send --------------------------------

#[tokio::test]
async fn the_merged_set_the_ledger_and_the_sequence_are_stored_before_the_batch_leaves() {
    let device = Device::published(60);
    let before = device.held();
    let mut node = PoolNode::holding(60);
    node.suspended = true;
    let mut directory = DirectoryClient::new(node);
    let kept = {
        let network = public();
        let mut refilling = pin!(device.profile.refill_for_tests(&network, &mut directory));
        let mut context = Context::from_waker(Waker::noop());

        assert!(
            matches!(refilling.as_mut().poll(&mut context), Poll::Pending),
            "the refill waits for the node"
        );

        assert_eq!(device.held().len(), MAX_HELD_ONE_TIME_PREKEYS);
        assert!(before.iter().all(|id| device.held().contains(id)));
        assert_eq!(device.highest_sent(PEER), Some(2));
        assert_eq!(device.signed_floor().batch_sequence, 2);
        device
            .kept_unconfirmed()
            .expect("the batch in flight is kept")
    };
    let node = directory.into_node();
    assert_eq!(node.batches[0], kept, "the bytes kept are the bytes sent");
    assert!(
        ids_of(&node.batches[0])
            .iter()
            .all(|id| device.held().contains(id)),
        "the private halves of the batch in flight are held"
    );
    assert_eq!(node.batches[0].sequence, 2);
}

// ---- the sequence of each node ----------------------------------------------

#[test]
fn the_next_sequence_is_one_above_the_larger_of_the_two_counters() {
    assert_eq!(next_sequence(None, 1), Some(2));
    assert_eq!(next_sequence(Some(5), 1), Some(6));
    assert_eq!(next_sequence(Some(5), 9), Some(10));
    assert_eq!(next_sequence(Some(9), 9), Some(10));
}

#[test]
fn the_next_sequence_does_not_overflow_and_never_is_the_largest_number() {
    assert_eq!(next_sequence(Some(u64::MAX - 2), 1), Some(u64::MAX - 1));
    assert_eq!(next_sequence(Some(u64::MAX - 1), 1), None);
    assert_eq!(next_sequence(Some(u64::MAX), 1), None);
    assert_eq!(next_sequence(None, u64::MAX), None);
    assert_eq!(next_sequence(Some(1), u64::MAX), None);
}

#[tokio::test]
async fn the_first_refill_of_a_created_identity_signs_at_sequence_two() {
    let device = Device::published(10);

    let (_, node) = refill(&device.profile, PoolNode::holding(10)).await;

    assert_eq!(node.batches[0].sequence, FIRST_VERSION + 1);
    assert_eq!(device.highest_sent(PEER), Some(2));
    assert_eq!(
        device.signed_floor(),
        SignedFloor {
            bundle_version: FIRST_VERSION,
            batch_sequence: 2
        },
        "the signed counter follows the batch"
    );
}

#[tokio::test]
async fn the_sequence_is_one_above_the_highest_sent_to_the_node() {
    let device = Device::published(10);
    batch_sequence::record_sent(&device.profile.database, PEER, 7).unwrap();

    let (_, node) = refill(&device.profile, PoolNode::holding(10)).await;

    assert_eq!(node.batches[0].sequence, 8);
    assert_eq!(device.highest_sent(PEER), Some(8));
}

#[tokio::test]
async fn a_second_refill_at_the_same_node_signs_above_the_first() {
    let device = Device::published(10);
    let (_, first) = refill(&device.profile, PoolNode::holding(10)).await;
    spend(&device.profile, &ids_of(&first.batches[0])[..40]);

    let (_, second) = refill(&device.profile, PoolNode::holding(60)).await;

    assert_eq!(first.batches[0].sequence, 2);
    assert_eq!(second.batches[0].sequence, 3);
    assert_eq!(device.highest_sent(PEER), Some(3));
}

#[tokio::test]
async fn a_node_the_device_never_sent_to_signs_above_the_signed_counter() {
    let device = Device::published(10);
    let (_, first) = refill(&device.profile, PoolNode::holding(10)).await;
    spend(&device.profile, &ids_of(&first.batches[0])[..40]);

    let (_, other) = refill(&device.profile, PoolNode::at(b"another node", 0)).await;

    assert_eq!(other.batches[0].sequence, 3);
    assert_eq!(device.highest_sent(b"another node"), Some(3));
    assert_eq!(
        device.highest_sent(PEER),
        Some(2),
        "each node has its own record"
    );
}

#[tokio::test]
async fn a_stored_sequence_of_the_largest_number_signs_nothing() {
    for stored in [u64::MAX, u64::MAX - 1] {
        let device = Device::published(10);
        batch_sequence::record_sent(&device.profile.database, PEER, stored).unwrap();
        let before = device.held();

        let (outcome, node) = refill(&device.profile, PoolNode::holding(10)).await;

        assert!(
            matches!(outcome, Err(RefillError::NoBatchSequence)),
            "{stored}: {outcome:?}"
        );
        assert_eq!(node.batches.len(), 0, "no request left");
        assert_eq!(device.held(), before);
        assert_eq!(device.highest_sent(PEER), Some(stored), "never lowered");
    }
}

#[tokio::test]
async fn a_sequence_another_handle_recorded_makes_a_re_read_and_a_new_number() {
    let device = Device::published(10);
    let other = device.restarted();
    let mut rival_pending = true;
    let _hook = set_between_read_and_record(move || {
        if std::mem::take(&mut rival_pending) {
            batch_sequence::record_sent(&other.database, PEER, 2).unwrap();
        }
    });

    let (outcome, node) = refill(&device.profile, PoolNode::holding(10)).await;

    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(
        node.batches[0].sequence, 3,
        "the number the rival took is not used"
    );
    assert_eq!(device.highest_sent(PEER), Some(3));
}

#[tokio::test]
async fn a_node_whose_number_is_taken_every_time_signs_and_sends_nothing() {
    let device = Device::published(10);
    let before = device.held();
    let counter = device.profile.stored_signed_floor_record().unwrap();
    let other = device.restarted();
    let mut taken = 10;
    let _hook = set_between_read_and_record(move || {
        taken += 10;
        batch_sequence::record_sent(&other.database, PEER, taken).unwrap();
    });

    let (outcome, node) = refill(&device.profile, PoolNode::holding(10)).await;

    assert!(
        matches!(outcome, Err(RefillError::SequenceContended)),
        "{outcome:?}"
    );
    assert_eq!(node.batches.len(), 0, "no request left");
    assert_eq!(device.held(), before, "the set is not touched");
    assert_eq!(
        device.profile.stored_signed_floor_record().unwrap(),
        counter,
        "the counter is not raised"
    );
    assert!(device.kept_unconfirmed().is_none());
}

#[tokio::test]
async fn the_record_of_a_node_is_named_by_its_peer_id_bytes_in_lower_case_hex() {
    let device = Device::published(10);

    refill(&device.profile, PoolNode::at(&[0xAB, 0x01], 0))
        .await
        .0
        .unwrap();

    assert!(
        device
            .profile
            .database
            .get("batch.sequence.v1.ab01")
            .unwrap()
            .is_some()
    );
    assert_eq!(device.highest_sent(&[0xAB, 0x01]), Some(2));
    assert_eq!(device.highest_sent(&[0xAB, 0x02]), None);
}

#[tokio::test]
async fn the_same_peer_id_bytes_reached_again_continue_the_one_counter() {
    let device = Device::published(10);
    let (_, first) = refill(&device.profile, PoolNode::at(&[0xAB, 0x01], 0)).await;
    spend(&device.profile, &ids_of(&first.batches[0])[..10]);

    let (_, again) = refill(&device.profile, PoolNode::at(&[0xAB, 0x01], 90)).await;

    assert_eq!(again.batches[0].sequence, 3);
}

#[tokio::test]
async fn a_peer_id_of_no_bytes_or_over_255_bytes_signs_nothing() {
    for peer_id in [Vec::new(), vec![7; 256]] {
        let device = Device::published(10);
        let before = device.held();

        let (outcome, node) = refill(&device.profile, PoolNode::at(&peer_id, 0)).await;

        assert!(
            matches!(
                outcome,
                Err(RefillError::Store(StoreError::BatchSequence(
                    BatchSequenceError::NodePeerIdInvalid
                )))
            ),
            "{} bytes: {outcome:?}",
            peer_id.len()
        );
        assert_eq!(node.batches.len(), 0, "no request left");
        assert_eq!(device.held(), before);
    }
}

// ---- the held set shared with other handles ------------------------------------

#[test]
fn a_key_another_handle_spent_meanwhile_is_skipped_and_the_rest_dropped() {
    let device = Device::published(10);
    let ids = device.held();
    let other = device.restarted();
    let mut spent = Some(ids[0]);
    let _hook = set_between_read_and_replace(move || {
        if let Some(id) = spent.take() {
            // The other handle replaces the set once, so the first write loses.
            spend(&other, &[id]);
        }
    });

    spend(&device.profile, &ids[..3]);

    assert_eq!(device.held(), ids[3..].to_vec());
}

#[test]
fn a_set_another_handle_replaces_every_time_is_a_typed_refusal_and_stays() {
    let device = Device::published(10);
    let ids = device.held();
    let other = device.restarted();
    let mut rival_ids = Vec::from(&ids[5..]).into_iter();
    let _hook = set_between_read_and_replace(move || {
        if let Some(id) = rival_ids.next() {
            spend(&other, &[id]);
        }
    });

    let outcome = device.profile.settle(|state| state.drop_keys(&ids[..2]));

    assert!(
        matches!(outcome, Err(RefillError::HeldPrekeysContended)),
        "{outcome:?}"
    );
    assert_eq!(
        device.held(),
        [ids[..5].to_vec(), ids[8..].to_vec()].concat(),
        "only the rival removed keys, one per attempt"
    );
}

// ---- the merge ----------------------------------------------------------------

#[test]
fn a_batch_that_goes_above_the_cap_is_its_own_error_and_the_set_is_untouched() {
    let device = Device::published(1);
    let before = device.held();
    let mut held = device.profile.held_for_refill().unwrap().prekeys;
    let (_public, private) =
        generate_one_time_prekeys(MAX_ONE_TIME_PREKEYS_PER_PUBLISH, &|id| before.contains(&id))
            .unwrap();

    let refused = merge(&mut held, private);

    assert!(matches!(refused, Err(RefillError::OverCap)));
    assert_eq!(sorted(held.one_time_prekey_ids()), before);
    assert_eq!(device.held(), before);
}

#[test]
fn a_merge_that_succeeds_holds_the_old_keys_and_the_new_ones() {
    let device = Device::published(1);
    let mut held = device.profile.held_for_refill().unwrap().prekeys;
    let (public, private) = generate_one_time_prekeys(5, &|_| false).unwrap();

    merge(&mut held, private).unwrap();

    assert_eq!(held.one_time_prekey_ids().len(), 6);
    assert!(
        public
            .iter()
            .all(|key| held.one_time_prekey_ids().contains(&key.id))
    );
}

#[test]
fn each_refusal_of_the_merge_has_its_own_error() {
    assert!(matches!(
        merge_refusal(CryptoError::TooManyOneTimePrekeys),
        RefillError::OverCap
    ));
    assert!(matches!(
        merge_refusal(CryptoError::DuplicateOneTimePrekeyId),
        RefillError::RepeatedId
    ));
    assert!(matches!(
        merge_refusal(CryptoError::MalformedMessage),
        RefillError::Crypto(CryptoError::MalformedMessage)
    ));
}
