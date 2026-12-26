// SPDX-License-Identifier: AGPL-3.0-only
//! A recovery that meets `CONFLICT` merges and publishes the next version (ADR
//! 0014 section 2.4, "the publisher fetches, merges and publishes v+1",
//! follow-up F6 of section 5), on the real wire: the `sdk` against the real
//! `pigeon-node` binary. The seed, the records, the signatures, the profile
//! (Argon2id at the test cost of ADR 0002 section 2.3, amendment 2026-11-10)
//! and the node's checks (the floor, the stale rule, the revival rule) are the
//! real ones. A sibling device of the account, and the relay that delivers its
//! lists, are played by signing `DeviceList`s with the account's keys, which is
//! what any device that holds the seed can do.
//!
//! The setup that makes the node answer `CONFLICT` to the first list of the
//! recovery: the node serves v2 (the first device and a sibling `J`), and holds
//! `J` as revoked from a list **below its floor** (ADR 0014 section 2.4,
//! "Revocations that arrive below the floor"), which no served list shows. The
//! recovery fetches v2, signs v3 with `J` listed and its own key added, and the
//! node refuses it. A module of the `recovery` test binary (the `nested-cargo`
//! group of `.config/nextest.toml`).

use pigeon_proto::directory::RecordKind as WireRecordKind;
use std::sync::{Mutex, atomic::AtomicBool};

use crate::support::faulty::{FaultPlan, Faulty, Op, Rule};

use super::*;

fn fresh_key() -> DeviceAuthPublicKey {
    pigeon_crypto::mothers::device_auth_public_key()
}

fn sign(seed: &str, version: u64, devices: &DeviceSet) -> Vec<u8> {
    crate::support::signed_device_list(&account_of(seed), version, devices)
}

/// What the node did to the `DeviceList`s of the device under test.
struct Seen {
    /// How many it saw.
    publishes: AtomicUsize,
    /// The bytes of each of them, in the order they were sent.
    sent: Mutex<Vec<Vec<u8>>>,
    /// A list a sibling publishes right after the first refusal as `CONFLICT`
    /// (taken once).
    after_conflict: Mutex<Option<Vec<u8>>>,
    /// Bytes the node serves, in place of the list it holds, to the first fetch
    /// of the `DeviceList` after the first `CONFLICT` (taken once).
    served_after_conflict: Mutex<Option<Vec<u8>>>,
    /// Whether a list of the device was refused as `CONFLICT` yet.
    conflicted: AtomicBool,
}

/// Opens connections to the real node through which every `DeviceList` of the
/// device is counted and, after the first `CONFLICT`, a sibling's list is
/// published to the same node.
struct SiblingConnector {
    seen: Arc<Seen>,
}

impl SiblingConnector {
    fn new(after_conflict: Option<Vec<u8>>) -> Self {
        Self::serving(after_conflict, None)
    }

    /// As `new`, and the first fetch of the `DeviceList` after the first
    /// `CONFLICT` gets `served` instead of the list the node holds.
    fn serving(after_conflict: Option<Vec<u8>>, served: Option<Vec<u8>>) -> Self {
        Self {
            seen: Arc::new(Seen {
                publishes: AtomicUsize::new(0),
                sent: Mutex::new(Vec::new()),
                after_conflict: Mutex::new(after_conflict),
                served_after_conflict: Mutex::new(served),
                conflicted: AtomicBool::new(false),
            }),
        }
    }

    fn publishes(&self) -> usize {
        self.seen.publishes.load(Ordering::SeqCst)
    }

    /// The bytes of every `DeviceList` the device sent, in order.
    fn sent(&self) -> Vec<Vec<u8>> {
        self.seen.sent.lock().unwrap().clone()
    }
}

/// A directory connection to the real node that logs the list publishes.
///
/// Stays a hand double: it wraps the real node and answers a list fetch with the
/// list a sibling published after a refusal, state `Faulty` has no action for.
struct SiblingNode {
    inner: <Libp2pConnector as DirectoryConnector>::Node,
    seen: Arc<Seen>,
}

impl DirectoryConnector for SiblingConnector {
    type Node = SiblingNode;

    async fn connect_directory(
        &self,
        entry: pigeon_sdk::port::NetworkEntry<'_>,
        address: &str,
    ) -> Result<SiblingNode, TransportError> {
        Ok(SiblingNode {
            inner: crate::support::connector()
                .connect_directory(entry, address)
                .await?,
            seen: Arc::clone(&self.seen),
        })
    }
}

impl DirectoryNode for SiblingNode {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &pigeon_sdk::port::ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        let publishes_list = matches!(
            request,
            DirectoryRequest::PublishRecord {
                kind: WireRecordKind::DeviceList,
                ..
            }
        );
        if let DirectoryRequest::PublishRecord {
            kind: WireRecordKind::DeviceList,
            record,
        } = &request
        {
            self.seen.publishes.fetch_add(1, Ordering::SeqCst);
            self.seen.sent.lock().unwrap().push(record.clone());
        }
        let fetches_list = matches!(
            request,
            DirectoryRequest::FetchRecord {
                kind: WireRecordKind::DeviceList,
                ..
            }
        );
        if fetches_list && self.seen.conflicted.load(Ordering::SeqCst) {
            let served = self.seen.served_after_conflict.lock().unwrap().take();
            if let Some(record) = served {
                return Ok(DirectoryResponse::FetchRecord { record });
            }
        }
        let response = self.inner.request(request, via).await?;
        let conflict = matches!(
            response,
            DirectoryResponse::Error {
                code: ErrorCode::Conflict,
                ..
            }
        );
        if publishes_list && conflict {
            self.seen.conflicted.store(true, Ordering::SeqCst);
            let sibling = self.seen.after_conflict.lock().unwrap().take();
            if let Some(record) = sibling {
                let taken = self
                    .inner
                    .request(
                        DirectoryRequest::PublishRecord {
                            kind: WireRecordKind::DeviceList,
                            record,
                        },
                        via,
                    )
                    .await?;
                assert!(
                    matches!(taken, DirectoryResponse::PublishRecord { .. }),
                    "the node refused the list of the sibling: {taken:?}"
                );
            }
        }
        Ok(response)
    }
}

/// The account of a first device, v2 served with the sibling `J` (id 2), and
/// `J` held as revoked by the node from a list below its floor. Returns the
/// sibling's key, the devices of v2 and the list a sibling that knows the
/// revocation publishes as v3.
async fn node_that_holds_a_hidden_revocation(
    address: &str,
    first: &FirstDevice,
) -> (DeviceAuthPublicKey, DeviceSet, Vec<u8>) {
    let first_records = first.identity.published_records().unwrap().unwrap();
    let first_devices = lower_devices(first_records.kept_list(), &account_of(&first.seed));
    let sibling = fresh_key();
    let mut served = first_devices;
    served.add(id(2), sibling).unwrap();
    publish_list(address, &first.seed, 2, &served).await;
    let mut revoked = served.clone();
    revoked.revoke(&sibling).unwrap();
    let below_the_floor = sign(&first.seed, 1, &revoked);
    let refused = directory_of(address)
        .await
        .publish_record(
            RecordKind::DeviceList,
            below_the_floor,
            crate::support::TestSender::new().permit(),
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(
        refused,
        TransportError::DirectoryRefused {
            code: ErrorCode::Stale,
            ..
        }
    ));
    let merge = sign(&first.seed, 3, &revoked);
    (sibling, served, merge)
}

#[tokio::test]
async fn a_conflict_the_recovery_meets_ends_with_one_merged_v_plus_1_and_no_revoked_key_back() {
    let scene = RecoveryScene::start().await;
    let (sibling, _served, merge) =
        node_that_holds_a_hidden_revocation(&scene.address, &scene.first).await;
    let connector = SiblingConnector::new(Some(merge));
    let directory = tempfile::tempdir().unwrap();

    let recovered = activate_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&directory),
    )
    .await
    .unwrap();

    // The refused v3 and the one merge: exactly two lists from the recovery.
    assert_eq!(connector.publishes(), 2);
    assert_eq!(recovered.device_list_version, 4);
    let list = served_list(&scene.address, &scene.first.seed).await;
    assert_eq!(list.version(), 4);
    assert_eq!(
        list.devices().status(&sibling),
        Some(DeviceStatus::Revoked(id(2)))
    );
    let own_key = list.devices().active_key(id(3)).unwrap();
    assert_eq!(list.devices().active().len(), 2);
    assert!(list.devices().active_key(id(1)).is_some());
    // The device keeps the merged list as its own, settled, and is a usable
    // identity with its bundle at the node.
    let own = recovered.identity.published_records().unwrap().unwrap();
    assert_eq!(own.device_list().version(), 4);
    assert_eq!(
        own.device_list().devices().active_key(sdk_device(id(3))),
        Some(sdk_key(&own_key))
    );
    assert!(own.is_settled());
    assert_eq!(recovered.published.one_time_prekeys_stored, 5);
    let account_id = account_of(&scene.first.seed).account_id().unwrap();
    let resolved = resolved_device(&scene.address, &account_id, id(3)).await;
    assert_eq!(resolved.device().device_id(), id(3));
}

#[tokio::test]
async fn a_conflict_no_served_list_explains_ends_the_recovery_at_once_and_keeps_the_profile() {
    let scene = RecoveryScene::start().await;
    let _hidden = node_that_holds_a_hidden_revocation(&scene.address, &scene.first).await;
    let connector = SiblingConnector::new(None);
    let directory = tempfile::tempdir().unwrap();

    let error = activate_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    // v3 refused: the served list is still v2, so nothing explains the node
    // and signing the same join again would only burn a version.
    assert!(matches!(error, RecoveryError::DeviceListConflict));
    assert_eq!(connector.publishes(), 1);
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        2
    );
    assert_profile_is_kept_unconfirmed(&directory, &scene.first.seed, id(3));
}

#[tokio::test]
async fn a_recovery_that_ended_unexplained_is_finished_once_a_sibling_publishes_the_merge() {
    let scene = RecoveryScene::start().await;
    let (sibling, _served, merge) =
        node_that_holds_a_hidden_revocation(&scene.address, &scene.first).await;
    let directory = tempfile::tempdir().unwrap();
    let error = activate_via(
        &SiblingConnector::new(None),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(error, RecoveryError::DeviceListConflict));
    // The sibling now publishes the list that holds the revocation.
    directory_of(&scene.address)
        .await
        .publish_record(
            RecordKind::DeviceList,
            merge,
            crate::support::TestSender::new().permit(),
        )
        .await
        .unwrap();

    let finished = begin_recovery_in(
        &crate::support::connector(),
        &scene.address,
        &scene.first.seed,
        support::test_cost_environment(),
    )
    .await
    .unwrap()
    .finish(
        &crate::support::connector(),
        &recovered_path(&directory),
        PASSWORD.as_bytes(),
        pigeon_sdk::recovery::GateResult::PasswordVerified,
        PREKEYS,
        &SystemClock,
    )
    .await
    .unwrap();

    let pigeon_sdk::recovery::Finish::Recovered(recovered) = finished else {
        panic!("the profile was removed");
    };
    let list = served_list(&scene.address, &scene.first.seed).await;
    assert_eq!(list.version(), recovered.device_list_version);
    assert_eq!(
        list.devices().status(&sibling),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert!(list.devices().active_key(id(3)).is_some());
    assert_eq!(list.devices().active().len(), 2);
}

/// Finishes the recovery of `seed` over `connector` with a passed gate.
async fn finish_over<C: DirectoryConnector>(
    connector: &C,
    address: &str,
    seed: &str,
    path: &Path,
) -> Result<pigeon_sdk::recovery::Finish, RecoveryError> {
    begin_recovery_in(
        &crate::support::connector(),
        address,
        seed,
        support::test_cost_environment(),
    )
    .await?
    .finish(
        connector,
        path,
        PASSWORD.as_bytes(),
        pigeon_sdk::recovery::GateResult::PasswordVerified,
        PREKEYS,
        &SystemClock,
    )
    .await
}

/// A recovery that ended unexplained: the profile is kept unconfirmed and the
/// node still holds the hidden revocation. Returns what the sibling publishes
/// next, the sibling's key and the profile's directory.
async fn unexplained_recovery(
    address: &str,
    first: &FirstDevice,
) -> (Vec<u8>, DeviceAuthPublicKey, tempfile::TempDir) {
    let (sibling, _served, merge) = node_that_holds_a_hidden_revocation(address, first).await;
    let directory = tempfile::tempdir().unwrap();
    let error = activate_via(
        &SiblingConnector::new(None),
        address,
        &first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(error, RecoveryError::DeviceListConflict));
    (merge, sibling, directory)
}

#[tokio::test]
async fn a_finishing_that_meets_a_conflict_goes_on_with_the_list_the_sibling_then_publishes() {
    let scene = RecoveryScene::start().await;
    let (merge, sibling, directory) = unexplained_recovery(&scene.address, &scene.first).await;
    let connector = SiblingConnector::new(Some(merge));

    let finished = finish_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&directory),
    )
    .await
    .unwrap();

    let pigeon_sdk::recovery::Finish::Recovered(recovered) = finished else {
        panic!("the profile was removed");
    };
    // The refused list and the one signed on the list the sibling published.
    assert_eq!(connector.publishes(), 2);
    let list = served_list(&scene.address, &scene.first.seed).await;
    assert_eq!(list.version(), recovered.device_list_version);
    assert_eq!(
        list.devices().status(&sibling),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert!(list.devices().active_key(id(3)).is_some());
    assert_eq!(list.devices().active().len(), 2);
}

#[tokio::test]
async fn a_finishing_that_meets_a_conflict_nothing_explains_signs_once_and_keeps_the_profile() {
    let scene = RecoveryScene::start().await;
    let (_merge, _sibling, directory) = unexplained_recovery(&scene.address, &scene.first).await;
    let connector = FaultConnector::new(Fault::Conflict);

    let error = finish_over(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    assert!(matches!(error, RecoveryError::DeviceListConflict));
    assert_eq!(connector.list_publishes.load(Ordering::SeqCst), 1);
    assert_profile_is_kept_unconfirmed(&directory, &scene.first.seed, id(3));
}

/// A list at version 9 that lists only the first device, signed by `seed`.
fn forged_v9(seed: &str, first: &FirstDevice) -> Vec<u8> {
    let records = first.identity.published_records().unwrap().unwrap();
    sign(
        seed,
        9,
        &lower_devices(records.kept_list(), &account_of(&first.seed)),
    )
}

/// The node serves `forged` after the `CONFLICT`: the recovery must believe
/// nothing of it, sign nothing above it, and move no floor.
async fn forged_list_after_a_conflict_moves_nothing(forged: impl FnOnce(&FirstDevice) -> Vec<u8>) {
    let scene = RecoveryScene::start().await;
    let (_sibling, _served, merge) =
        node_that_holds_a_hidden_revocation(&scene.address, &scene.first).await;
    let connector = SiblingConnector::serving(None, Some(forged(&scene.first)));
    let directory = tempfile::tempdir().unwrap();

    let error = activate_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    // The refused v3 is the only list the recovery signed: nothing above the
    // forged version 9, and the node still serves v2.
    assert!(matches!(error, RecoveryError::DeviceList(_)), "{error:?}");
    assert_eq!(connector.publishes(), 1);
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        2
    );
    assert_profile_is_kept_unconfirmed(&directory, &scene.first.seed, id(3));
    // The forged version raised no floor: once the sibling publishes the merge
    // (v3), the finishing signs v4, not v10.
    directory_of(&scene.address)
        .await
        .publish_record(
            RecordKind::DeviceList,
            merge,
            crate::support::TestSender::new().permit(),
        )
        .await
        .unwrap();
    let finished = finish_over(
        &crate::support::connector(),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&directory),
    )
    .await
    .unwrap();
    assert!(matches!(
        finished,
        pigeon_sdk::recovery::Finish::Recovered(_)
    ));
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        4
    );
}

#[tokio::test]
async fn a_list_the_node_serves_after_a_conflict_that_another_account_signed_is_not_believed() {
    forged_list_after_a_conflict_moves_nothing(|first| {
        let stranger = new_seed_texts().canonical;
        forged_v9(&stranger, first)
    })
    .await;
}

#[tokio::test]
async fn a_list_the_node_serves_after_a_conflict_with_a_damaged_signature_is_not_believed() {
    forged_list_after_a_conflict_moves_nothing(|first| {
        let mut damaged = forged_v9(&first.seed, first);
        let last = damaged.len() - 1;
        damaged[last] ^= 0x01;
        damaged
    })
    .await;
}

/// Every `DeviceList` in `sent` (bytes the device put on the wire) has at most
/// one active key under each id: ADR 0025 2.8.4, no round lists the key of the
/// recovery beside another key that is not revoked under its id.
async fn assert_no_list_shares_an_id(address: &str, seed: &str, sent: &[Vec<u8>]) {
    let account = account_of(seed);
    let account_id = account.account_id().unwrap();
    let doc_bytes = directory_of(address)
        .await
        .fetch_record(FetchKind::IdentityDoc, *account_id.as_bytes())
        .await
        .unwrap();
    let doc = VerifiedIdentityDoc::verify(&doc_bytes, &account_id, None, None).unwrap();
    for bytes in sent {
        let list = VerifiedDeviceList::verify(bytes, doc.keys(), None).unwrap();
        let ids = list
            .devices()
            .active()
            .iter()
            .map(|(device_id, _)| *device_id)
            .collect::<Vec<_>>();
        let mut unique = ids.clone();
        unique.sort_unstable_by_key(|device_id| device_id.get());
        unique.dedup();
        assert_eq!(
            ids.len(),
            unique.len(),
            "version {} lists two active keys under one id",
            list.version()
        );
    }
}

#[tokio::test]
async fn a_merge_never_lists_the_recovering_key_beside_another_active_key_under_its_id() {
    let scene = RecoveryScene::start().await;
    let (sibling, served, _merge) =
        node_that_holds_a_hidden_revocation(&scene.address, &scene.first).await;
    // After the first `CONFLICT` a sibling publishes v3 with the revocation of
    // `J` and its own key `L` under id 3, the id the recovery chose.
    let holder = fresh_key();
    let mut sibling_list = served;
    sibling_list.revoke(&sibling).unwrap();
    sibling_list.add(id(3), holder).unwrap();
    let connector = SiblingConnector::new(Some(sign(&scene.first.seed, 3, &sibling_list)));
    let directory = tempfile::tempdir().unwrap();

    let error = activate_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    // The refused v3 and one list that revokes the key of the recovery; no
    // list lists it beside `L`.
    assert!(matches!(error, RecoveryError::DeviceIdTaken), "{error:?}");
    assert_eq!(connector.publishes(), 2);
    assert_no_list_shares_an_id(&scene.address, &scene.first.seed, &connector.sent()).await;
    let list = served_list(&scene.address, &scene.first.seed).await;
    assert_eq!(list.version(), 4);
    assert_eq!(list.devices().active_key(id(3)), Some(holder));
    assert_eq!(list.devices().revoked().len(), 2);
    assert!(list.devices().revoked().contains(&sibling));
    assert_profile_is_kept_unconfirmed(&directory, &scene.first.seed, id(3));
    // The next start removes the profile: a verified served list revokes it.
    let finished = finish_over(
        &crate::support::connector(),
        &scene.address,
        &scene.first.seed,
        &recovered_path(&directory),
    )
    .await
    .unwrap();
    assert!(matches!(
        finished,
        pigeon_sdk::recovery::Finish::Removed(pigeon_sdk::recovery::Removal::KeyRevoked)
    ));
    assert!(!recovered_path(&directory).exists());
}

const LIST_PUBLISH: Op = Op::PublishRecord(WireRecordKind::DeviceList);

/// Rules under which siblings publish just before each of the first three
/// `DeviceList`s of the device (`lists`, in order), so the node answers `STALE`
/// to the first two, and the third is answered `CONFLICT` without reaching the
/// node while the node serves the newer list published before it.
fn racing(lists: [Vec<u8>; 3]) -> Vec<Rule> {
    let mut rules: Vec<Rule> = (1..)
        .zip(lists)
        .map(|(number, record)| {
            Rule::on(LIST_PUBLISH)
                .call(number)
                .precedes(DirectoryRequest::PublishRecord {
                    kind: WireRecordKind::DeviceList,
                    record,
                })
        })
        .collect();
    rules.push(
        Rule::on(LIST_PUBLISH)
            .call(3)
            .answers(DirectoryResponse::error(ErrorCode::Conflict)),
    );
    rules
}

#[tokio::test]
async fn a_recovery_signs_at_most_the_bound_in_all_when_stale_rounds_end_in_a_conflict() {
    let scene = RecoveryScene::start().await;
    // Three genuine newer lists, one published before each of the first three
    // publications of the device: v2 adds a sibling under id 3, v3 another
    // under id 4, v4 another under id 5. The device chose id 2 and keeps it.
    let records = scene.first.identity.published_records().unwrap().unwrap();
    let mut v2 = lower_devices(records.kept_list(), &account_of(&scene.first.seed));
    v2.add(id(3), fresh_key()).unwrap();
    let mut v3 = v2.clone();
    v3.add(id(4), fresh_key()).unwrap();
    let mut v4 = v3.clone();
    v4.add(id(5), fresh_key()).unwrap();
    let plan = FaultPlan::new(racing([
        sign(&scene.first.seed, 2, &v2),
        sign(&scene.first.seed, 3, &v3),
        sign(&scene.first.seed, 4, &v4),
    ]));
    let connector = Faulty::new(crate::support::connector(), plan.clone());
    let directory = tempfile::tempdir().unwrap();

    let error = activate_via(
        &connector,
        &scene.address,
        &scene.first.seed,
        &recovered_path(&directory),
    )
    .await
    .err()
    .unwrap();

    // STALE, STALE, CONFLICT with a newer list that changes the join: the
    // bound (LV15) is spent, so the merge reads the list the node serves and
    // signs nothing more.
    assert!(
        matches!(error, RecoveryError::VersionFloorNotReached),
        "{error:?}"
    );
    assert_eq!(MAX_LISTING_ATTEMPTS, 3);
    assert_eq!(
        usize::try_from(plan.calls(LIST_PUBLISH)).unwrap(),
        MAX_LISTING_ATTEMPTS
    );
    assert_eq!(
        served_list(&scene.address, &scene.first.seed)
            .await
            .version(),
        4
    );
    assert_profile_is_kept_unconfirmed(&directory, &scene.first.seed, id(2));
}
