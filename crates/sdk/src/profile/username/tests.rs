// SPDX-License-Identifier: AGPL-3.0-only
//! The username runner on a real profile file (Argon2id at its production cost, a
//! real `SQLCipher` database) with a clock the test moves, a real account that signs
//! every record, and a double of the node that records what it was sent. One test per
//! rule of spec 3.6.4 and 3.6.5 the runner runs.

use std::path::PathBuf;
use std::time::Duration;

use pigeon_core::account::Account;
use pigeon_core::handle_publication::{
    HandleStep, HeldName, IndexKeys, PublicationRefusal, PublicationState, Published, sign_step,
};
use pigeon_crypto::handle::index_key::{HandleIndexKey, HandleSuffix, IndexKind};
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::identity_records::handle_entry::{
    HandleEntryContext, HandleEntryError, VerifiedHandleEntry,
};
use pigeon_crypto::mothers;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::HandlePublishOutcome;
use pigeon_proto::directory::handle_limits::DEFAULT_RESERVED_HANDLE_NAMES;
use pigeon_proto::handle_entry::HandleKind;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::own_handles;

use super::*;
use crate::profile::environment::ProfileEnvironment;

const SEED: &[u8; 64] = mothers::provisioning_a();
const PASSWORD: &str = "username test password";
const NOW: u64 = 1_800_000_000;
const DAY: u64 = 24 * 60 * 60;
const BOTH: IndexKeys = IndexKeys {
    full_handle: true,
    name: true,
};
const NAME: IndexKeys = IndexKeys {
    full_handle: false,
    name: true,
};
const FULL: IndexKeys = IndexKeys {
    full_handle: true,
    name: false,
};

const fn keys_with(index: IndexKind) -> IndexKeys {
    match index {
        IndexKind::FullHandle => FULL,
        IndexKind::Name => NAME,
    }
}

fn stored(kind: IndexKind) -> KeyOutcome {
    KeyOutcome {
        kind,
        outcome: HandlePublishOutcome::Stored { version: 1 },
    }
}

fn network() -> NetworkId {
    NetworkId::new(b"net".to_vec()).unwrap()
}

fn name(text: &str) -> HandleName {
    HandleName::from_canonical(text.as_bytes()).unwrap()
}

fn wanted(text: &str, state: PublicationState) -> Published {
    Published {
        name: name(text),
        state,
    }
}

/// `text` held under exactly the keys of the choice `state`.
fn settled(text: &str, state: PublicationState) -> HeldName {
    HeldName::new(name(text), state, state.keys()).unwrap()
}

/// A node double: what it was sent, in order, what it answers (`Stored` unless
/// scripted), an optional failure on the n-th publish, and the records it serves.
#[derive(Default)]
struct Node {
    sent: Vec<(IndexKind, [u8; 32], Vec<u8>)>,
    answers: std::collections::VecDeque<HandlePublishOutcome>,
    fail_on: Option<usize>,
    /// What the node says it holds at most under a key; 32 when not set.
    key_capacity: Option<u32>,
    calls: usize,
    served: std::collections::HashMap<[u8; 32], Vec<Vec<u8>>>,
}

impl UsernameNode for Node {
    fn publish_handle(
        &mut self,
        kind: IndexKind,
        _network: &NetworkId,
        index_key: [u8; 32],
        record: &[u8],
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<HandlePublishOutcome, TransportError>> + Send {
        self.calls += 1;
        let answer = if self.fail_on == Some(self.calls) {
            Err(TransportError::UnexpectedResponse)
        } else {
            self.sent.push((kind, index_key, record.to_vec()));
            Ok(self
                .answers
                .pop_front()
                .unwrap_or(HandlePublishOutcome::Stored { version: 1 }))
        };
        std::future::ready(answer)
    }

    fn lookup_handle(
        &mut self,
        _network: &NetworkId,
        index_key: [u8; 32],
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Ok(self.served.get(&index_key).cloned().unwrap_or_default()))
    }

    fn search_handles(
        &mut self,
        _network: &NetworkId,
        name_key: [u8; 32],
        after: Option<[u8; 32]>,
    ) -> impl Future<Output = Result<HandlesPage, TransportError>> + Send {
        // Pages of eight; the cursor is the number of records already served.
        let all = self.served.get(&name_key).cloned().unwrap_or_default();
        let start = after.map_or(0, |cursor| usize::from(cursor[0]));
        let page: Vec<Vec<u8>> = all.iter().skip(start).take(8).cloned().collect();
        let next = (start + page.len() < all.len()).then(|| {
            let mut cursor = [0; 32];
            cursor[0] = u8::try_from(start + page.len()).unwrap_or(u8::MAX);
            cursor
        });
        std::future::ready(Ok(HandlesPage {
            records: page,
            next_after: next,
            key_capacity: self.key_capacity.unwrap_or(32),
        }))
    }
}

struct Scene {
    _directory: tempfile::TempDir,
    path: PathBuf,
    clock: ManualClock,
    profile: Profile,
    account: Account,
    config: UsernameConfig,
}

impl Scene {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let clock = ManualClock::at_unix_secs(NOW);
        let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
        let profile =
            Profile::open_or_create_in(&path, PASSWORD.as_bytes(), SEED, &environment).unwrap();
        Self {
            _directory: directory,
            path,
            clock,
            profile,
            account: Account::from_seed_bytes(SEED, RegistrationId::generate()).unwrap(),
            config: UsernameConfig::standard().unwrap(),
        }
    }

    async fn publish<N: UsernameNode>(
        &self,
        node: &mut N,
        want: &Published,
    ) -> Result<UsernameOutcome, UsernameError> {
        self.profile
            .publish_username(&self.account, &network(), want, &self.config, node)
            .await
    }

    fn own(&self) -> Option<OwnHandle> {
        own_handles::load(&self.profile.database, &network()).unwrap()
    }

    fn keys_of(&self, text: &str) -> ([u8; 32], [u8; 32]) {
        let suffix = HandleSuffix::of(&self.account.account_id().unwrap());
        (
            *HandleIndexKey::full_handle(&name(text), &suffix).as_bytes(),
            *HandleIndexKey::name(&name(text)).as_bytes(),
        )
    }

    fn move_clock(&self, seconds: u64) {
        self.clock.advance(Duration::from_secs(seconds));
    }

    /// The record of `alice` that this account signs as `version` at `at` for the key of `index`.
    fn signed_for(&self, kind: HandleKind, index: IndexKind, version: u64, at: u64) -> Vec<u8> {
        let step = HandleStep {
            kind,
            name: name("alice"),
            keys: keys_with(index),
        };
        let records = sign_step(&self.account, &step, &network(), version, at).unwrap();
        assert_eq!(records.len(), 1, "one record for one key");
        records.into_iter().next().unwrap()
    }

    /// Asserts that each record of `sent` is for the key it was sent under and for no other: a
    /// reader at `now` takes it there and refuses it at the key step under the other key of the
    /// name. Returns the kind, the version and the time of each.
    #[track_caller]
    fn signed_per_key(
        &self,
        sent: &[(IndexKind, [u8; 32], Vec<u8>)],
        now: u64,
    ) -> Vec<(HandleKind, u64, u64)> {
        let mut signed = Vec::new();
        for (at, (kind, key, record)) in sent.iter().enumerate() {
            let read = |key: &HandleIndexKey| {
                let context = HandleEntryContext {
                    network_id: &network(),
                    received_under: key,
                    now,
                };
                VerifiedHandleEntry::verify(record, &self.config.rules(), &context)
            };
            let entry = read(&HandleIndexKey::received(*kind, *key))
                .unwrap_or_else(|refusal| panic!("record {at} under its key: {refusal:?}"));
            let other_key = match kind {
                IndexKind::FullHandle => HandleIndexKey::name(entry.name()),
                IndexKind::Name => {
                    HandleIndexKey::full_handle(entry.name(), &HandleSuffix::of(entry.account_id()))
                }
            };
            assert_eq!(
                read(&other_key).err(),
                Some(HandleEntryError::WrongIndexKey),
                "record {at} under the other key"
            );
            signed.push((entry.kind(), entry.version(), entry.published_at()));
        }
        signed
    }

    /// The records of `node` as the verifier of a client reads them.
    fn read(&self, node: &Node, at: usize) -> VerifiedHandleEntry {
        let (kind, key, record) = &node.sent[at];
        let found = verify_served(
            std::slice::from_ref(record),
            &network(),
            *kind,
            *key,
            &self.config,
            NOW + 30 * DAY,
        );
        assert_eq!(found.len(), 1, "record {at} verifies under its key");
        found.into_iter().next().unwrap()
    }
}

#[test]
fn the_first_name_in_state_three_signs_one_record_for_each_key_as_one_version() {
    let scene = Scene::new();
    let mut node = Node::default();
    let outcome = block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FindableByName),
    ));
    assert_eq!(
        outcome.unwrap(),
        UsernameOutcome::Published {
            results: vec![stored(IndexKind::FullHandle), stored(IndexKind::Name)]
        }
    );
    let (full, name_key) = scene.keys_of("alice");
    assert_eq!(node.sent.len(), 2);
    assert_eq!(
        (node.sent[0].0, node.sent[0].1),
        (IndexKind::FullHandle, full)
    );
    assert_eq!(
        (node.sent[1].0, node.sent[1].1),
        (IndexKind::Name, name_key)
    );
    assert_ne!(node.sent[0].2, node.sent[1].2, "one record for each key");
    assert_eq!(
        scene.signed_per_key(&node.sent, NOW),
        [(HandleKind::Entry, 1, NOW); 2]
    );
    let kept = scene.own().unwrap();
    assert_eq!(kept.last_version(), 1);
    assert_eq!(kept.name_published_at(), Some(NOW));
    assert!(kept.pending().is_none());
    assert_eq!(
        kept.current().unwrap().found(),
        PublicationState::FindableByName
    );
}

#[test]
fn state_two_sends_the_record_under_the_full_handle_key_only() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    assert_eq!(node.sent.len(), 1);
    assert_eq!(node.sent[0].0, IndexKind::FullHandle);
}

#[test]
fn state_one_for_a_new_network_signs_and_sends_nothing() {
    let scene = Scene::new();
    let mut node = Node::default();
    let outcome =
        block_on(scene.publish(&mut node, &wanted("alice", PublicationState::NotPublished)));
    assert_eq!(outcome.unwrap(), UsernameOutcome::Unchanged);
    assert_eq!(node.sent.len(), 0);
    assert!(scene.own().is_none());
}

#[test]
fn the_same_choice_again_costs_no_version() {
    let scene = Scene::new();
    let mut node = Node::default();
    let want = wanted("alice", PublicationState::FindableByName);
    block_on(scene.publish(&mut node, &want)).unwrap();
    let outcome = block_on(scene.publish(&mut node, &want)).unwrap();
    assert_eq!(outcome, UsernameOutcome::Unchanged);
    assert_eq!(node.sent.len(), 2);
    assert_eq!(scene.own().unwrap().last_version(), 1);
}

/// One case that the client wires its reserved list into the plan: the seven
/// names are held by the config tests (`ReservedNames` in crypto and the node).
#[test]
fn a_reserved_name_is_refused_before_anything_is_signed() {
    let scene = Scene::new();
    let mut node = Node::default();
    let outcome = block_on(scene.publish(
        &mut node,
        &wanted("pigeon", PublicationState::FullHandleOnly),
    ));
    assert!(matches!(
        outcome,
        Err(UsernameError::Refused(PublicationRefusal::ReservedName))
    ));
    assert_eq!(node.sent.len(), 0);
    assert!(scene.own().is_none());
}

#[test]
fn leaving_state_three_withdraws_only_the_name_key_entry() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FindableByName),
    ))
    .unwrap();
    let before = node.sent.len();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    assert_eq!(node.sent.len(), before + 1);
    let (_, name_key) = scene.keys_of("alice");
    assert_eq!(
        (node.sent[before].0, node.sent[before].1),
        (IndexKind::Name, name_key)
    );
    let withdrawal = scene.read(&node, before);
    assert_eq!(
        (withdrawal.kind(), withdrawal.version()),
        (HandleKind::Withdrawal, 2)
    );
    assert_eq!(
        scene.own().unwrap().current().unwrap().found(),
        PublicationState::FullHandleOnly
    );
}

#[test]
fn a_rename_within_a_day_is_refused_and_signs_nothing() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FindableByName),
    ))
    .unwrap();
    scene.move_clock(DAY - 1);
    let outcome = block_on(scene.publish(
        &mut node,
        &wanted("alicia", PublicationState::FindableByName),
    ));
    assert!(matches!(
        outcome,
        Err(UsernameError::Refused(PublicationRefusal::RenameTooSoon { available_at })) if available_at == NOW + DAY
    ));
    assert_eq!(node.sent.len(), 2);
    assert_eq!(scene.own().unwrap().last_version(), 1);
}

#[test]
fn a_rename_a_day_later_withdraws_the_old_name_under_both_keys_then_publishes_the_new_one() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FindableByName),
    ))
    .unwrap();
    scene.move_clock(DAY);
    let outcome = block_on(scene.publish(
        &mut node,
        &wanted("alicia", PublicationState::FindableByName),
    ))
    .unwrap();
    assert_eq!(
        outcome,
        UsernameOutcome::Published {
            results: vec![
                stored(IndexKind::FullHandle),
                stored(IndexKind::Name),
                stored(IndexKind::FullHandle),
                stored(IndexKind::Name),
            ]
        }
    );
    let (old_full, old_name) = scene.keys_of("alice");
    let (new_full, new_name) = scene.keys_of("alicia");
    let order: Vec<(IndexKind, [u8; 32])> = node.sent[2..]
        .iter()
        .map(|(kind, key, _)| (*kind, *key))
        .collect();
    assert_eq!(
        order,
        [
            (IndexKind::FullHandle, old_full),
            (IndexKind::Name, old_name),
            (IndexKind::FullHandle, new_full),
            (IndexKind::Name, new_name),
        ]
    );
    let at = NOW + DAY;
    assert_eq!(
        scene.signed_per_key(&node.sent[2..], at),
        [
            (HandleKind::Withdrawal, 2, at),
            (HandleKind::Withdrawal, 2, at),
            (HandleKind::Entry, 3, at),
            (HandleKind::Entry, 3, at),
        ]
    );
    let (withdrawal, entry) = (scene.read(&node, 2), scene.read(&node, 4));
    assert_eq!(
        (
            withdrawal.kind(),
            withdrawal.version(),
            withdrawal.name().as_str()
        ),
        (HandleKind::Withdrawal, 2, "alice")
    );
    assert_eq!(
        (entry.kind(), entry.version(), entry.name().as_str()),
        (HandleKind::Entry, 3, "alicia")
    );
    let kept = scene.own().unwrap();
    assert_eq!(kept.name_published_at(), Some(NOW + DAY));
    assert_eq!(kept.last_version(), 3);
}

#[test]
fn a_step_the_node_did_not_finish_is_sent_again_as_signed_and_no_version_is_spent() {
    let scene = Scene::new();
    let mut node = Node {
        fail_on: Some(2),
        ..Node::default()
    };
    let want = wanted("alice", PublicationState::FindableByName);
    let failed = block_on(scene.publish(&mut node, &want));
    assert!(matches!(failed, Err(UsernameError::Transport(_))));
    let kept = scene.own().unwrap();
    assert_eq!(kept.pending().unwrap().unsent(), NAME);
    let (left, signed) = kept.pending().unwrap().next_unsent().unwrap();
    assert_eq!(left, IndexKind::Name);
    assert_ne!(signed, node.sent[0].2, "the record of the other key");
    node.fail_on = None;
    let outcome = block_on(scene.publish(&mut node, &want)).unwrap();
    assert_eq!(
        outcome,
        UsernameOutcome::Published {
            results: vec![stored(IndexKind::Name)]
        }
    );
    assert_eq!(node.sent.len(), 2);
    assert_eq!(node.sent[1].0, IndexKind::Name);
    assert_eq!(node.sent[1].2, signed, "as it was signed at first");
    assert_eq!(
        scene.signed_per_key(&node.sent, NOW),
        [(HandleKind::Entry, 1, NOW); 2]
    );
    let done = scene.own().unwrap();
    assert!(done.pending().is_none());
    assert_eq!(done.last_version(), 1);
}

#[test]
fn a_kept_step_survives_a_restart_and_is_finished_by_the_next_call() {
    let scene = Scene::new();
    let mut node = Node {
        fail_on: Some(1),
        ..Node::default()
    };
    let want = wanted("alice", PublicationState::FullHandleOnly);
    assert!(block_on(scene.publish(&mut node, &want)).is_err());
    let Scene {
        path,
        clock,
        account,
        config,
        _directory,
        profile,
    } = scene;
    drop(profile);
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let reopened =
        Profile::open_or_create_in(&path, PASSWORD.as_bytes(), SEED, &environment).unwrap();
    let mut second = Node::default();
    block_on(reopened.publish_username(&account, &network(), &want, &config, &mut second)).unwrap();
    assert_eq!(second.sent.len(), 1);
    assert_eq!(second.sent[0].0, IndexKind::FullHandle);
    assert_eq!(
        own_handles::load(&reopened.database, &network())
            .unwrap()
            .unwrap()
            .last_version(),
        1
    );
}

/// The full handle is answered and the answer of the name key is lost. Both records were signed
/// before the first one left, so the app sends the second one after a restart and signs nothing.
#[test]
fn after_a_restart_between_the_keys_the_kept_record_of_the_name_key_is_sent_as_signed() {
    let scene = Scene::new();
    let mut node = Node {
        fail_on: Some(2),
        ..Node::default()
    };
    let want = wanted("alice", PublicationState::FindableByName);
    assert!(block_on(scene.publish(&mut node, &want)).is_err());
    let kept = scene.own().unwrap();
    let pending = kept.pending().unwrap();
    assert_eq!(pending.unsent(), NAME, "the full handle was answered");
    let (_, signed) = pending.next_unsent().unwrap();
    let Scene {
        path,
        clock,
        account,
        config,
        _directory,
        profile,
    } = scene;
    drop(profile);
    clock.advance(Duration::from_hours(1));
    let environment = ProfileEnvironment::for_open().with_wall_clock(clock.wall_clock());
    let reopened =
        Profile::open_or_create_in(&path, PASSWORD.as_bytes(), SEED, &environment).unwrap();
    let mut second = Node::default();

    block_on(reopened.publish_username(&account, &network(), &want, &config, &mut second)).unwrap();

    let name_key = *HandleIndexKey::name(&name("alice")).as_bytes();
    assert_eq!(second.sent, [(IndexKind::Name, name_key, signed.to_vec())]);
    let done = own_handles::load(&reopened.database, &network())
        .unwrap()
        .unwrap();
    assert_eq!((done.last_version(), done.pending()), (1, None));
}

#[test]
fn a_name_that_was_unpublished_is_published_again_without_the_rename_limit() {
    let scene = Scene::new();
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    block_on(scene.publish(&mut node, &wanted("alice", PublicationState::NotPublished))).unwrap();
    assert_eq!(
        scene.own().unwrap().current().unwrap().found(),
        PublicationState::NotPublished
    );
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    assert_eq!(scene.own().unwrap().last_version(), 3);
}

#[test]
fn the_default_configuration_holds_the_default_list_and_the_default_skew() {
    let config = UsernameConfig::standard().unwrap();
    assert_eq!(config.max_clock_skew_seconds(), 300);
    assert!(config.reserved().check(&name("pigeon")).is_err());
    assert!(config.reserved().check(&name("alice")).is_ok());
}

#[test]
fn the_configuration_refuses_a_skew_outside_60_to_3600_and_a_bad_list() {
    for refused in [59, 3_601] {
        assert_eq!(
            UsernameConfig::new(DEFAULT_RESERVED_HANDLE_NAMES, refused).err(),
            Some(UsernameConfigError::SkewOutOfRange)
        );
    }
    for accepted in [60, 3_600] {
        assert!(UsernameConfig::new(DEFAULT_RESERVED_HANDLE_NAMES, accepted).is_ok());
    }
    assert!(matches!(
        UsernameConfig::new(["Admin"], 300),
        Err(UsernameConfigError::ReservedNames(_))
    ));
    assert!(matches!(
        UsernameConfig::new(["admin", "admin"], 300),
        Err(UsernameConfigError::ReservedNames(_))
    ));
}

#[test]
fn a_served_record_under_another_key_or_expired_is_dropped_and_the_highest_version_stays() {
    let scene = Scene::new();
    let sign = |kind, version: u64, at: u64| scene.signed_for(kind, IndexKind::Name, version, at);
    let (_, name_key) = scene.keys_of("alice");
    let (full_key, _) = scene.keys_of("alice");
    let old = sign(HandleKind::Entry, 1, NOW);
    let newer = sign(HandleKind::Withdrawal, 2, NOW + 1);
    let ancient = sign(HandleKind::Entry, 3, NOW - 100 * DAY);
    let served = vec![old, newer.clone(), ancient, b"not a record".to_vec()];
    let at = NOW + 2;
    let found = verify_served(
        &served,
        &network(),
        IndexKind::Name,
        name_key,
        &scene.config,
        at,
    );
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].version(), found[0].kind()),
        (2, HandleKind::Withdrawal)
    );
    let mut reversed = served.clone();
    reversed.reverse();
    let found = verify_served(
        &reversed,
        &network(),
        IndexKind::Name,
        name_key,
        &scene.config,
        at,
    );
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].version(),
        2,
        "a lower version after it does not replace it"
    );
    let fork = sign(HandleKind::Entry, 2, NOW + 1);
    let found = verify_served(
        &[newer.clone(), fork],
        &network(),
        IndexKind::Name,
        name_key,
        &scene.config,
        at,
    );
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].kind(),
        HandleKind::Withdrawal,
        "the first of one version stays"
    );
    let wrong_key = verify_served(
        &[newer],
        &network(),
        IndexKind::Name,
        full_key,
        &scene.config,
        at,
    );
    assert!(wrong_key.is_empty());
}

/// The records under the full-handle key and under the name key of `alice` that a node serves.
fn serving(scene: &Scene, full: Vec<Vec<u8>>, by_name: Vec<Vec<u8>>) -> Node {
    let (full_key, name_key) = scene.keys_of("alice");
    Node {
        served: [(full_key, full), (name_key, by_name)].into(),
        ..Node::default()
    }
}

fn lookup(scene: &Scene, node: &mut Node) -> HandleLookup {
    let suffix = HandleSuffix::of(&scene.account.account_id().unwrap());
    block_on(
        scene
            .profile
            .lookup_handle(&network(), &name("alice"), &suffix, &scene.config, node),
    )
    .unwrap()
}

fn search(scene: &Scene, node: &mut Node) -> Vec<AccountHandle> {
    block_on(
        scene
            .profile
            .search_handles(&network(), &name("alice"), &scene.config, node),
    )
    .unwrap()
}

/// A node that puts the records of one key under the other: the reader drops them, whatever the
/// node checked.
#[test]
fn a_record_signed_for_the_other_key_is_dropped_by_a_lookup_and_by_a_search() {
    use HandleKind::{Entry, Withdrawal};
    let scene = Scene::new();
    let full = |kind, version| scene.signed_for(kind, IndexKind::FullHandle, version, NOW);
    let by_name = |kind, version| scene.signed_for(kind, IndexKind::Name, version, NOW);
    for kind in [Entry, Withdrawal] {
        let mut node = serving(&scene, vec![by_name(kind, 2)], vec![full(kind, 2)]);
        assert_eq!(
            lookup(&scene, &mut node),
            HandleLookup::NotFound,
            "{kind:?}"
        );
        assert_eq!(search(&scene, &mut node), [], "{kind:?}");
    }
    // A copied withdrawal of a higher version does not drop the entry that is for the key.
    let mut node = serving(
        &scene,
        vec![full(Entry, 1), by_name(Withdrawal, 2)],
        vec![by_name(Entry, 1), full(Withdrawal, 2)],
    );
    let HandleLookup::Accounts(found) = lookup(&scene, &mut node) else {
        panic!("the entry for the full handle was dropped");
    };
    assert!(
        matches!(found.as_slice(), [LookedUp::Found(entry)] if entry.version == 1),
        "{found:?}"
    );
    let listed: Vec<u64> = search(&scene, &mut node)
        .iter()
        .map(|entry| entry.version)
        .collect();
    assert_eq!(listed, [1]);
}

mod far_future;
mod outcomes;
mod removed;
mod renewal;
mod withdrawal;

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn the_own_username_reads_what_the_store_holds_and_nothing_before_the_first_publication() {
    let scene = Scene::new();
    assert_eq!(scene.profile.own_username(&network()).unwrap(), None);
    let mut node = Node::default();
    block_on(scene.publish(
        &mut node,
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();

    let own = scene.profile.own_username(&network()).unwrap().unwrap();

    assert_eq!(Some(own), scene.own());
    let other = NetworkId::new(b"other".to_vec()).unwrap();
    assert_eq!(scene.profile.own_username(&other).unwrap(), None);
}

#[test]
fn the_rename_time_is_a_day_after_the_name_and_a_time_ahead_of_the_clock_counts_as_zero() {
    let scene = Scene::new();
    let hold = |name_published_at| {
        OwnHandle::new(
            Some(settled("alice", PublicationState::FullHandleOnly)),
            name_published_at,
            1,
            None,
        )
    };
    let at = |own: &OwnHandle| scene.profile.rename_available_at(own, &scene.config);

    assert_eq!(at(&hold(Some(NOW))).unwrap(), Some(NOW + DAY));
    assert_eq!(at(&hold(Some(NOW + 300))).unwrap(), Some(NOW + 300 + DAY));
    assert_eq!(at(&hold(None)).unwrap(), None);
    // The clock was ahead when the entry was kept and was corrected: the rename is open, as
    // `publish_username` reads it, and the time says so (a day after 0, in the past).
    let ahead = hold(Some(NOW + 301));
    assert_eq!(at(&ahead).unwrap(), Some(DAY));
    own_handles::replace(&scene.profile.database, &network(), None, &ahead).unwrap();
    let mut node = Node::default();
    block_on(scene.publish(&mut node, &wanted("bob", PublicationState::FullHandleOnly)))
        .expect("the rename that the status calls open is taken");
}
