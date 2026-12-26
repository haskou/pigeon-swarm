// SPDX-License-Identifier: AGPL-3.0-only
//! The one publication of the own `DeviceList` on a real profile (`SQLCipher`
//! at its production cost) with real signatures, over a scripted directory
//! node. One harness drives the operations that
//! sign from an active device (a linking, a reconcile, the revocation of
//! another device and of the own key); the recovery's listing has its own
//! tests in `keep`.
//!
//! `RevokeOwn` ends the device (its key is revoked in the list it keeps), so
//! the tests that need a second round use [`MULTI_ROUND`].

use crate::identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey;
use crate::test_support::signing::listing_grant;
use std::{sync::Arc, time::Duration};

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{AccountKeys, device_list::DeviceSet},
    local_protection::MonotonicClock,
};

use super::{
    LinkingWindow, OwnListError, OwnListOperation, OwnListOutcome, OwnListSubject, PublishFailure,
    fetch_served, publish_noting_the_keep, publish_own_device_list,
};
use crate::{
    directory::DirectoryClient,
    linking::{Deadline, ListNode, OfferedListing, test_support::ManualMonotonic},
    profile::{
        Profile, SpentAuthorization, UserAuthorization,
        own_observation::tests::{Scene, device, new_key},
    },
    recovery::TypedSeedProof,
};

mod compaction;
mod dropped_below_floor;
mod floor;
mod keep;
mod kept_result;
mod listed;
mod offered_elsewhere;
mod proof;
mod refusals;
mod revoked;
mod run_grant;
mod served;
mod window;

/// The operations that sign from an active device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Op {
    Linking,
    Reconcile,
    RevokeDevice,
    RevokeOwn,
}

/// Every operation, the one that ends the device last.
pub(super) const OPS: [Op; 4] = [Op::Linking, Op::Reconcile, Op::RevokeDevice, Op::RevokeOwn];

/// The operations that can sign twice in one publication.
pub(super) const MULTI_ROUND: [Op; 3] = [Op::Linking, Op::Reconcile, Op::RevokeDevice];

/// What every publication acts for, owned by the harness.
pub(super) struct Fixture {
    pub(super) account: Account,
    pub(super) account_id: AccountId,
    pub(super) keys: AccountKeys,
    pub(super) identity_doc: Vec<u8>,
}

impl Fixture {
    fn of(scene: &Scene) -> Self {
        let account = scene.profile.stored_account().unwrap();
        Self {
            account_id: scene.account_id(),
            keys: scene.keys(),
            identity_doc: scene.identity_doc(),
            account,
        }
    }

    pub(super) fn subject(&self) -> OwnListSubject<'_> {
        OwnListSubject {
            account: &self.account,
            account_id: &self.account_id,
            keys: &self.keys,
            identity_doc_bytes: &self.identity_doc,
        }
    }
}

/// A real profile of an account whose first list (version 1) lists this
/// device, a node that serves it, and the means to run an operation.
pub(super) struct Bench {
    pub(super) scene: Scene,
    pub(super) fixture: Fixture,
    pub(super) node: ListNode,
    pub(super) directory: DirectoryClient<ListNode>,
    /// The clock of the linking window; the tests move or replace it.
    pub(super) clock: Arc<dyn MonotonicClock>,
    /// The bytes of the first list.
    pub(super) first: Vec<u8>,
    /// The key of the second device, once the bench has linked it.
    pub(super) second: Option<DeviceAuthPublicKey>,
    /// The key a reconcile receives in a list the node does not serve yet.
    pub(super) third: DeviceAuthPublicKey,
}

impl Bench {
    /// This device alone in the first list, which the profile keeps and the
    /// node serves.
    pub(super) fn new() -> Self {
        let scene = Scene::new();
        scene.baseline();
        let first = scene.list(1, &scene.first_devices());
        Self::around(scene, first)
    }

    /// A profile that holds no records yet, of an account whose only device
    /// is a second one: the state a recovery from the seed starts in.
    pub(super) fn recovering() -> Self {
        let scene = Scene::new();
        let mut devices = DeviceSet::new();
        devices.add(device(2), new_key()).unwrap();
        let first = scene.list(1, &devices);
        Self::around(scene, first)
    }

    fn around(scene: Scene, first: Vec<u8>) -> Self {
        let node = ListNode::serving(first.clone());
        Self {
            fixture: Fixture::of(&scene),
            directory: DirectoryClient::new(node.clone()),
            node,
            clock: Arc::new(ManualMonotonic::stopped()),
            first,
            scene,
            second: None,
            third: new_key(),
        }
    }

    /// A bench whose account has two devices: this one and a second one that
    /// a linking listed (the kept list and the served one are version 2).
    pub(super) async fn with_second() -> Self {
        let mut bench = Self::new();
        let key = new_key();
        bench.link(key).await.unwrap();
        bench.second = Some(key);
        bench
    }

    /// The bench after the application was killed and started again.
    pub(super) fn restart(self) -> Self {
        let Self {
            scene,
            node,
            clock,
            first,
            second,
            third,
            ..
        } = self;
        let scene = scene.restart();
        Self {
            fixture: Fixture::of(&scene),
            directory: DirectoryClient::new(node.clone()),
            node,
            clock,
            first,
            scene,
            second,
            third,
        }
    }

    fn profile(&self) -> &Profile {
        &self.scene.profile
    }

    /// The list this device kept, or the first one when it reads none.
    fn held(&self) -> VerifiedOwnList {
        held_list(&self.scene.profile, &self.fixture, &self.first)
    }

    /// A linking of `key`: step four's call.
    pub(super) async fn link(
        &mut self,
        key: DeviceAuthPublicKey,
    ) -> Result<OwnListOutcome, OwnListError> {
        let profile = &self.scene.profile;
        let subject = self.fixture.subject();
        let offered = OfferedListing::for_test(SdkDeviceAuthPublicKey::from_crypto(key));
        let fetched = fetch_served(&mut self.directory, profile, &subject).await?;
        let held = held_list(profile, &self.fixture, &self.first);
        let window = LinkingWindow {
            clock: self.clock.as_ref(),
            deadline: Deadline::sent_at(Duration::ZERO),
        };
        let result = publish_own_device_list(
            &mut self.directory,
            profile,
            &subject,
            OwnListOperation::Linking {
                offered: &offered,
                window,
                fetched: &fetched,
                held: &held,
                grant: listing_grant(&self.fixture.account),
            },
        )
        .await;
        if matches!(result, Ok(OwnListOutcome::Published { .. })) {
            // The new device confirmed: the linking is settled, so the next
            // list does not revoke its key by the failure rule.
            profile.forget_offered_key(&key).unwrap();
        }
        result
    }

    /// The listing of a recovery: lists this device's key from the list the
    /// node served when the recovery began.
    pub(super) async fn list_recovering(&mut self) -> Result<OwnListOutcome, OwnListError> {
        let proof = TypedSeedProof::for_test(&self.fixture.account);
        let first = self.verified(self.first.clone());
        let subject = self.fixture.subject();
        publish_own_device_list(
            &mut self.directory,
            &self.scene.profile,
            &subject,
            OwnListOperation::RecoveryListing {
                proof,
                device_key: self.scene.own_key(),
                first: &first,
            },
        )
        .await
    }

    /// The authorization that was spent for this device.
    pub(super) fn spent(&self) -> SpentAuthorization {
        UserAuthorization::for_test(&self.fixture.account)
            .spend_for(&self.fixture.account)
            .unwrap()
    }

    /// The list a reconcile receives: the devices of the kept list and
    /// `third`, which the node does not serve.
    fn received(&self) -> Vec<VerifiedOwnList> {
        let mut devices = self.scene.first_devices();
        if let Some(second) = self.second {
            devices.add(device(2), second).unwrap();
        }
        devices.add(device(3), self.third).unwrap();
        let bytes = self.scene.list(2, &devices);
        vec![VerifiedOwnList::verify(bytes, &self.fixture.keys).unwrap()]
    }

    /// Runs `op` once.
    pub(super) async fn run(&mut self, op: Op) -> Result<OwnListOutcome, OwnListError> {
        if op == Op::Linking {
            return self.link(new_key()).await;
        }
        self.run_noting_the_keep(op)
            .await
            .map_err(|failure| failure.error)
    }

    /// Runs `op` once, an operation that is not a linking, and keeps the kept
    /// fact of the failure.
    pub(super) async fn run_noting_the_keep(
        &mut self,
        op: Op,
    ) -> Result<OwnListOutcome, PublishFailure> {
        let spent = self.spent();
        let received = self.received();
        let second = self.second.expect("the bench needs a second device");
        let operation = match op {
            Op::Reconcile => OwnListOperation::Reconcile {
                spent,
                received: &received,
            },
            Op::RevokeDevice => OwnListOperation::DeviceRevocation {
                spent,
                key: second,
                served: &[],
            },
            Op::RevokeOwn => OwnListOperation::OwnKeyRevocation { spent, served: &[] },
            Op::Linking => unreachable!("handled above"),
        };
        let subject = self.fixture.subject();
        publish_noting_the_keep(
            &mut self.directory,
            &self.scene.profile,
            &subject,
            operation,
        )
        .await
    }

    /// Runs `op` until its `count`-th request reaches the node (which hangs),
    /// then abandons it, as a process killed at that point does.
    pub(super) async fn abandon_at_request(&mut self, op: Op, count: usize) {
        let node = self.node.clone();
        tokio::select! {
            result = self.run(op) => panic!("the request must hang, the run ended: ok = {}", result.is_ok()),
            () = wait_for_publishes(&node, count) => {}
        }
    }

    /// The versions of the lists the node was asked to take, in order.
    pub(super) fn published_versions(&self) -> Vec<u64> {
        self.node
            .published()
            .into_iter()
            .map(|bytes| self.verified(bytes).version())
            .collect()
    }

    pub(super) fn verified(&self, bytes: Vec<u8>) -> VerifiedOwnList {
        VerifiedOwnList::verify(bytes, &self.fixture.keys).unwrap()
    }

    /// The bytes of the list the profile kept.
    pub(super) fn kept_bytes(&self) -> Vec<u8> {
        self.profile()
            .published_records_crypto(&self.fixture.account_id)
            .unwrap()
            .unwrap()
            .device_list_bytes()
            .to_vec()
    }

    pub(super) fn kept_version(&self) -> u64 {
        self.held().version()
    }

    /// A list of the account, signed by its keys, that lists this device, the
    /// second device (when linked) and `extra` under the ids 4 and above.
    pub(super) fn sibling(&self, version: u64, extra: &[DeviceAuthPublicKey]) -> Vec<u8> {
        let mut devices = self.scene.first_devices();
        if let Some(second) = self.second {
            devices.add(device(2), second).unwrap();
        }
        for (index, key) in extra.iter().enumerate() {
            let id = u8::try_from(4 + index).unwrap();
            devices.add(device(id), *key).unwrap();
        }
        self.scene.list(version, &devices)
    }

    /// A list of the account that lists the second device and revokes this
    /// device's own key.
    pub(super) fn sibling_removing_this_device(&self, version: u64) -> Vec<u8> {
        let mut devices = self.scene.first_devices();
        devices.revoke(&self.scene.own_key()).unwrap();
        if let Some(second) = self.second {
            devices.add(device(2), second).unwrap();
        }
        self.scene.list(version, &devices)
    }
}

/// The list the profile kept, or `first` when it holds none that reads.
fn held_list(profile: &Profile, fixture: &Fixture, first: &[u8]) -> VerifiedOwnList {
    match profile.published_records_crypto(&fixture.account_id) {
        Ok(Some(records)) => records.core_list().clone(),
        _ => VerifiedOwnList::verify(first.to_vec(), &fixture.keys).unwrap(),
    }
}

async fn wait_for_publishes(node: &ListNode, count: usize) {
    while node.published().len() < count {
        tokio::task::yield_now().await;
    }
}

/// A key the own observed set holds and the join lacks (a list the profile
/// observed but never adopted listed it and revoked it) is not listed by a
/// linking: the planner refuses it with `DeviceKeyKnown` before anything is
/// signed, kept or sent (spec §3.10.4 point 1).
#[tokio::test]
async fn a_linking_of_a_key_only_the_observed_set_holds_is_refused_before_signing() {
    let mut bench = Bench::new();
    let offered = new_key();
    let mut devices = bench.scene.first_devices();
    devices.add(device(2), offered).unwrap();
    devices.revoke(&offered).unwrap();
    let observed_only = bench.scene.list(2, &devices);
    bench
        .profile()
        .observe_received_own_list(
            &bench.fixture.account_id,
            &bench.fixture.keys,
            &observed_only,
        )
        .unwrap();
    assert!(
        bench.held().devices().status(&offered).is_none(),
        "the join lacks it"
    );
    let kept = bench.kept_bytes();

    let refused = bench.link(offered).await;

    assert!(
        matches!(
            refused,
            Err(OwnListError::Signing(
                pigeon_core::error::CoreError::Record(
                    pigeon_crypto::error::RecordError::DeviceKeyKnown
                )
            ))
        ),
        "refused as a key listed already: {:?}",
        refused.as_ref().err()
    );
    assert_eq!(bench.kept_bytes(), kept, "nothing was kept");
    assert_eq!(
        bench.node.published(),
        Vec::<Vec<u8>>::new(),
        "no request left"
    );
    // Control: a key no list showed is linked from the same state.
    assert!(bench.link(new_key()).await.is_ok());
}
