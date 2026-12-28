// SPDX-License-Identifier: AGPL-3.0-only
//! A device that was removed from its account signs and sends nothing for the username, also when
//! the removal is stored while a step is under way (ADR 0027 section 2.4). The node stops inside
//! one request, the test stores the removal meanwhile, and then the node answers.

use pigeon_store::own_handles::PendingStep;
use tokio::sync::Notify;

use super::*;
use crate::{
    error::SdkError,
    profile::own_observation::tests::{device, new_key},
    test_support::account::TestAccount,
};

const OBSERVED_SET_RECORD: &str = "own.observed_set.v1";

/// What the test and a [`Stopping`] node tell each other.
#[derive(Default)]
struct Gate {
    reached: Notify,
    opened: Notify,
}

/// A node that takes the record of its first publish and answers it once the gate is open.
struct Stopping<'gate> {
    node: Node,
    gate: &'gate Gate,
}

impl<'gate> Stopping<'gate> {
    fn at(gate: &'gate Gate) -> Self {
        Self {
            node: Node::default(),
            gate,
        }
    }
}

impl UsernameNode for Stopping<'_> {
    async fn publish_handle(
        &mut self,
        kind: IndexKind,
        network: &NetworkId,
        index_key: [u8; 32],
        record: &[u8],
        permit: SendPermit<'_>,
    ) -> Result<HandlePublishOutcome, TransportError> {
        let answer = self
            .node
            .publish_handle(kind, network, index_key, record, permit)
            .await;
        if self.node.calls == 1 {
            self.gate.reached.notify_one();
            self.gate.opened.notified().await;
        }
        answer
    }

    async fn lookup_handle(
        &mut self,
        network: &NetworkId,
        index_key: [u8; 32],
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        self.node.lookup_handle(network, index_key).await
    }

    async fn search_handles(
        &mut self,
        network: &NetworkId,
        name_key: [u8; 32],
        after: Option<[u8; 32]>,
    ) -> Result<HandlesPage, TransportError> {
        self.node.search_handles(network, name_key, after).await
    }
}

/// What a node was sent: the index, the key and the record of each publish.
type Sent = Vec<(IndexKind, [u8; 32], Vec<u8>)>;

/// A scene whose profile holds the first records of its account, and the account that signs the
/// list that removes this device.
struct Listed {
    scene: Scene,
    account: TestAccount,
}

impl Listed {
    fn new() -> Self {
        let (scene, account) = (Scene::new(), TestAccount::provisioning_a());
        account.keep_first_records(&scene.profile);
        Self { scene, account }
    }

    /// Stores a received list that revokes the key of this device.
    fn remove_this_device(&self) {
        let profile = &self.scene.profile;
        let mut devices = TestAccount::first_devices(profile);
        devices.add(device(2), new_key()).unwrap();
        devices
            .revoke(&profile.signer().public_key().unwrap())
            .unwrap();
        profile
            .observe_received_own_list(
                &self.account.account_id(),
                &self.account.keys(),
                &self.account.list(2, &devices),
            )
            .unwrap();
    }

    /// Publishes `want` and stores the removal while the first record is on its way. Returns the
    /// outcome and what the node was sent.
    fn removed_after_the_first_record(
        &self,
        want: &Published,
    ) -> (Result<UsernameOutcome, UsernameError>, Sent) {
        let gate = Gate::default();
        let mut node = Stopping::at(&gate);
        let outcome = block_on(async {
            let removal = async {
                gate.reached.notified().await;
                self.remove_this_device();
                gate.opened.notify_one();
            };
            tokio::join!(self.scene.publish(&mut node, want), removal).0
        });
        (outcome, node.node.sent)
    }

    fn kept_step(&self) -> PendingStep {
        self.scene.own().unwrap().pending().unwrap().clone()
    }

    /// Publishes `want` at a node that loses the first request, so the whole step stays kept.
    fn keep_a_step(&self, want: &Published) -> PendingStep {
        let mut lost = Node {
            fail_on: Some(1),
            ..Node::default()
        };
        let failed = block_on(self.scene.publish(&mut lost, want));
        assert!(
            matches!(failed, Err(UsernameError::Transport(_))),
            "{failed:?}"
        );
        self.kept_step()
    }
}

#[track_caller]
fn assert_removed(outcome: &Result<UsernameOutcome, UsernameError>) {
    assert!(
        matches!(
            outcome,
            Err(UsernameError::NotPermitted(SdkError::OwnDeviceRemoved))
        ),
        "{outcome:?}"
    );
}

#[test]
fn a_removal_seen_between_two_keys_sends_no_second_key() {
    let listed = Listed::new();

    let (outcome, sent) =
        listed.removed_after_the_first_record(&wanted("alice", PublicationState::FindableByName));

    let kinds: Vec<IndexKind> = sent.iter().map(|(kind, ..)| *kind).collect();
    assert_eq!(kinds, [IndexKind::FullHandle], "the record on its way");
    assert_removed(&outcome);
    let own = listed.scene.own().unwrap();
    assert_eq!(own.last_version(), 1, "nothing more was signed");
    assert_eq!(own.pending().unwrap().unsent(), NAME);
}

#[test]
fn a_removal_seen_between_the_withdrawal_and_the_new_entry_signs_and_sends_no_entry() {
    let listed = Listed::new();
    let scene = &listed.scene;
    block_on(scene.publish(
        &mut Node::default(),
        &wanted("alice", PublicationState::FullHandleOnly),
    ))
    .unwrap();
    scene.move_clock(DAY);

    let (outcome, sent) =
        listed.removed_after_the_first_record(&wanted("alicia", PublicationState::FullHandleOnly));

    assert_eq!(
        scene.signed_per_key(&sent, NOW + DAY),
        [(HandleKind::Withdrawal, 2, NOW + DAY)],
        "the withdrawal on its way"
    );
    assert_removed(&outcome);
    let own = scene.own().unwrap();
    assert_eq!(own.last_version(), 2, "no entry was signed");
    assert!(own.pending().is_none());
    let current = own.current().unwrap();
    assert_eq!(
        (current.name().as_str(), current.found()),
        ("alice", PublicationState::NotPublished)
    );
}

#[test]
fn a_removal_seen_while_a_kept_step_is_resumed_leaves_the_rest_as_signed() {
    let listed = Listed::new();
    let want = wanted("alice", PublicationState::FindableByName);
    let kept = listed.keep_a_step(&want);

    let (outcome, sent) = listed.removed_after_the_first_record(&want);

    assert_eq!(sent.len(), 1, "the record on its way");
    assert_removed(&outcome);
    assert_eq!(Some(listed.kept_step()), kept.without(FULL));
    assert_eq!(listed.scene.own().unwrap().last_version(), 1);
}

/// The withdrawal is signed and kept before the dial, so a removal that is stored during the dial
/// finds it kept.
#[test]
fn a_removal_seen_after_a_withdrawal_was_kept_sends_nothing_and_leaves_it_kept() {
    let listed = Listed::new();
    let scene = &listed.scene;
    let nothing = wanted("alice", PublicationState::NotPublished);
    block_on(scene.publish(
        &mut Node::default(),
        &wanted("alice", PublicationState::FindableByName),
    ))
    .unwrap();
    scene
        .profile
        .keep_withdrawal(&scene.account, &network(), &nothing, &scene.config)
        .unwrap();
    let kept = scene.own();
    listed.remove_this_device();
    let mut node = Node::default();

    let outcome = block_on(scene.publish(&mut node, &nothing));

    assert_removed(&outcome);
    assert_eq!(node.sent, []);
    assert_eq!(scene.own(), kept);
}

#[test]
fn an_observed_set_that_does_not_read_sends_nothing_and_keeps_the_step() {
    let listed = Listed::new();
    let scene = &listed.scene;
    let want = wanted("alice", PublicationState::FindableByName);
    listed.keep_a_step(&want);
    let kept = scene.own();
    let database = &scene.profile.database;
    let observed = database.get(OBSERVED_SET_RECORD).unwrap().unwrap().to_vec();
    database.put(OBSERVED_SET_RECORD, b"not a set").unwrap();
    let mut node = Node::default();

    // A withdrawal would be signed in the place of the kept entry.
    for refused in [&want, &wanted("alice", PublicationState::NotPublished)] {
        let outcome = block_on(scene.publish(&mut node, refused));
        assert!(
            matches!(
                outcome,
                Err(UsernameError::NotPermitted(SdkError::OwnRecordInvalid(_)))
            ),
            "{outcome:?}"
        );
        assert_eq!(node.sent, []);
        assert_eq!(scene.own(), kept);
    }

    database.put(OBSERVED_SET_RECORD, &observed).unwrap();
    block_on(scene.publish(&mut node, &want)).unwrap();
    assert_eq!(node.sent.len(), 2, "the next call sends the step");
    assert_eq!(scene.own().unwrap().last_version(), 1, "as it was signed");
}
