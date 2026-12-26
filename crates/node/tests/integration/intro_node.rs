// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queues on `/pigeon/mailbox/1` with every production adapter and no
//! port double: the custodian lookup over the real directory records,
//! the queue key and the read proof of `pigeon-crypto`, the combined purge, the
//! expiry, and the linking queue. The node is wired by the function `main`
//! calls (`pigeon_node::mailbox_v1::wiring::build_public`); records are real, signed
//! with keys from the operating system; the clock is moved by hand.
//!
//! The wire itself (a real libp2p connection) is `tests/integration/intro_wire.rs`.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use common::{
    intro_node::{
        DAY, INTRO_BLOB_BYTES, IntroNode, denied, put_request, read_challenge_request,
        read_request, reserve_request,
    },
    linking::{self as invitations, Invitation},
    records::{Account, Device},
};
use libp2p::PeerId;
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthPublicKey, intro_queue_key,
    signature_gate::VerificationGate,
};
use pigeon_node::{
    challenge::ChallengeBook,
    connection_gate::{SourceKeys, SourcePrefix},
    directory::{Admitted, DirectoryStores, NodeGate, PublishLimits},
    intro::{
        IntroPorts, IntroService, IntroStore, PutOutcome, QueueKind, Requester, ReserveOutcome,
        adapters::{
            CryptoIntroConfirmVerifier, CryptoIntroQueueKeys, CryptoIntroReadVerifier,
            CryptoLinkingConfirmVerifier, StoredIntroDevices,
        },
        purge::CombinedPurge,
        sweep::run_expiry_sweep,
    },
    records::{
        RecordStoreError,
        bundle::SqliteBundleStore,
        device_list::{DevicePurge, PurgeScope, SqliteDeviceListStore},
        handle_entry::{HandleStoreSetup, SqliteHandleStore},
        identity_doc::{NetworkAdmission, SqliteIdentityDocStore},
        profile::SqliteProfileStore,
    },
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        ChallengeRequest, ErrorCode, IntroTicket, PutIntro, ReadIntro, Request, ReserveIntro,
        Response,
    },
};

/// The days an unread intro blob lives by default (ADR 0021 section 2.7).
const EXPIRY_DAYS: u32 = 30;

fn ticket_of(response: Response) -> IntroTicket {
    match response {
        Response::ReserveIntro { ticket } => ticket,
        other => panic!("no ticket: {other:?}"),
    }
}

fn nonce_of(response: Response) -> ChallengeNonce {
    match response {
        Response::Challenge { nonce } => nonce,
        other => panic!("no challenge: {other:?}"),
    }
}

/// The honest write of a stranger `client`: ticket, then the blob.
fn write(node: &IntroNode, client: &PeerId, account: &Account, device_id: u8, fill: u8) {
    let ticket = ticket_of(node.handle(client, &reserve_request(account, device_id)));
    assert_eq!(
        node.handle(client, &put_request(account, device_id, ticket, fill)),
        Response::PutIntro
    );
}

/// The honest read of the device `reader` with its own key.
fn read_as(
    node: &IntroNode,
    client: &PeerId,
    account: &Account,
    reader: &Device,
    queue_device: &Device,
) -> Response {
    let nonce = nonce_of(node.handle(client, &read_challenge_request(account, queue_device)));
    let proof = account.intro_read_proof(reader, queue_device.id, &node.peer, &nonce);
    node.handle(
        client,
        &read_request(account, queue_device.id, proof, nonce),
    )
}

fn blobs_of(response: Response) -> Vec<Vec<u8>> {
    match response {
        Response::ReadIntro { blobs, .. } => blobs,
        other => panic!("no blobs: {other:?}"),
    }
}

#[test]
fn a_strangers_first_message_is_read_by_its_device_with_its_real_proof() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let (stranger, owner) = (PeerId::random(), PeerId::random());

    write(&node, &stranger, &account, 1, 0xA1);
    write(&node, &stranger, &account, 1, 0xA2);

    let blobs = blobs_of(read_as(&node, &owner, &account, &device, &device));
    assert_eq!(
        blobs,
        [vec![0xA1; INTRO_BLOB_BYTES], vec![0xA2; INTRO_BLOB_BYTES]]
    );
    // A read deletes nothing: only a confirm does (spec 4.5).
    assert_eq!(
        blobs_of(read_as(&node, &owner, &account, &device, &device)).len(),
        2
    );
}

#[test]
fn the_queue_is_named_by_the_hash_of_pigeon_crypto() {
    // The challenge is for the key the client computed with `pigeon-crypto`; the
    // node redeems it under the key its own adapter derives. Any other
    // derivation would make every honest read `DENIED`.
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let stranger = PeerId::random();
    write(&node, &stranger, &account, 1, 0xB1);
    let expected = intro_queue_key::intro_queue_key(&account.account_id_bytes(), 1);
    assert_eq!(
        common::intro_node::queue_key_of(&account, &device),
        expected
    );
    assert_eq!(
        blobs_of(read_as(
            &node,
            &PeerId::random(),
            &account,
            &device,
            &device
        ))
        .len(),
        1
    );
}

#[test]
fn only_a_node_that_holds_the_prekey_pool_of_the_active_key_is_the_custodian() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    let client = PeerId::random();
    let unknown = Account::bob();

    // Nothing published: unknown account.
    assert_eq!(
        node.handle(&client, &reserve_request(&account, 1)),
        denied()
    );
    // Identity, list and bundle but no prekey batch: not a custodian.
    node.publish_account(&account, &[&device]);
    assert_eq!(
        node.handle(&client, &reserve_request(&account, 1)),
        denied()
    );
    // A device the list does not name stays refused after the batch.
    node.publish_prekeys(&account, &device, 1);
    assert_eq!(
        node.handle(&client, &reserve_request(&account, 2)),
        denied()
    );
    // Another account the node knows nothing of.
    assert_eq!(
        node.handle(&client, &reserve_request(&unknown, 1)),
        denied()
    );
    // The custodian of device 1 gives a ticket.
    assert!(matches!(
        node.handle(&client, &reserve_request(&account, 1)),
        Response::ReserveIntro { .. }
    ));
}

/// The Key custody residual of ADR 0021 section 4: a `ReserveIntro` for a
/// device the node does not serve is refused
/// without charging any bucket, so a prober from one source prefix can ask at
/// the request rate of its connection for ever, and what it learns (a ticket or
/// `DENIED`) is whether the node is the custodian of a device. That fact is
/// already public through `FetchBundle`, which answers `NOT_FOUND` for a device
/// the node holds no bundle of.
#[test]
fn a_prober_from_one_prefix_learns_custody_at_the_request_rate_and_nothing_else_is_charged() {
    use pigeon_proto::directory::ErrorCode as DirectoryErrorCode;

    let node = IntroNode::new(&[]);
    let (account, custodian_device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &custodian_device);
    let prober = PeerId::random();

    // More than the burst of the source prefix (20): every one is `DENIED`, for
    // devices the node does not serve, and the repeats of one device too.
    for attempt in 0..30_u8 {
        let unserved = 2 + attempt % 25;
        assert_eq!(
            node.handle(&prober, &reserve_request(&account, unserved)),
            denied(),
            "attempt {attempt}"
        );
    }
    // The refusals charged nothing: the same prefix, with a full allowance, still
    // gets a ticket for the device the node is the custodian of.
    assert!(matches!(
        node.handle(&prober, &reserve_request(&account, 1)),
        Response::ReserveIntro { .. }
    ));
    // The fact the probe shows is public anyway: a bundle the node does not hold
    // is `NOT_FOUND` on the directory.
    assert_eq!(
        node.directory_request(DirectoryRequest::FetchBundle {
            account_id: account.account_id_bytes(),
            device_id: 2,
        }),
        DirectoryResponse::error(DirectoryErrorCode::NotFound)
    );
}

#[test]
fn a_prekey_pool_of_a_key_that_is_not_the_active_holder_does_not_make_a_custodian() {
    // The pool is published by the first key; a later list makes another key
    // the holder of the id. The purge removes the pool with the bundle, and
    // even a pool that survived a lost race would be another key's.
    let node = IntroNode::new(&[]);
    let (account, first, second) = (Account::alice(), Device::new(1), Device::new(1));
    node.make_custodian(&account, &first);
    assert!(matches!(
        node.handle(&PeerId::random(), &reserve_request(&account, 1)),
        Response::ReserveIntro { .. }
    ));
    assert!(matches!(
        node.directory_request(DirectoryRequest::PublishRecord {
            kind: RecordKind::DeviceList,
            record: account.list_revoking(2, &[&second], &[&first]),
        }),
        DirectoryResponse::PublishRecord { version: 2 }
    ));
    assert_eq!(
        node.handle(&PeerId::random(), &reserve_request(&account, 1)),
        denied()
    );
    // The new holder becomes the custodian by publishing its own batch.
    node.publish_account_bundle(&account, &second);
    node.publish_prekeys(&account, &second, 1);
    assert!(matches!(
        node.handle(&PeerId::random(), &reserve_request(&account, 1)),
        Response::ReserveIntro { .. }
    ));
}

#[test]
fn a_pool_that_another_key_wrote_does_not_make_a_custodian() {
    // The state a lost race leaves: the active holder's pool row names another
    // writer key. The row is edited in the file, as a purge that lost a race
    // against a write would leave it; the lookup compares the writer with the
    // active key and refuses.
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let client = PeerId::random();
    assert!(matches!(
        node.handle(&client, &reserve_request(&account, 1)),
        Response::ReserveIntro { .. }
    ));
    let file = rusqlite::Connection::open(node.data_dir().join("directory.db")).unwrap();
    let original: Vec<u8> = file
        .query_row("SELECT writer_key FROM prekey_pools", [], |row| row.get(0))
        .unwrap();
    file.execute(
        "UPDATE prekey_pools SET writer_key = ?1",
        [vec![0x05_u8; 33]],
    )
    .unwrap();
    assert_eq!(
        node.handle(&client, &reserve_request(&account, 1)),
        denied()
    );
    file.execute("UPDATE prekey_pools SET writer_key = ?1", [original])
        .unwrap();
    assert!(matches!(
        node.handle(&client, &reserve_request(&account, 1)),
        Response::ReserveIntro { .. }
    ));
}

#[test]
fn a_key_that_stops_being_the_active_holder_loses_its_queue_with_its_bundle() {
    let node = IntroNode::new(&[]);
    let (account, old, new) = (Account::alice(), Device::new(1), Device::new(1));
    node.make_custodian(&account, &old);
    write(&node, &PeerId::random(), &account, 1, 0xC1);
    assert_eq!(
        node.intro.slice_bytes(QueueKind::Stranger),
        INTRO_BLOB_BYTES as u64
    );

    let published = node.directory_request(DirectoryRequest::PublishRecord {
        kind: RecordKind::DeviceList,
        record: account.list_revoking(2, &[&new], &[&old]),
    });
    assert!(matches!(
        published,
        DirectoryResponse::PublishRecord { version: 2 }
    ));

    assert_eq!(node.intro.slice_bytes(QueueKind::Stranger), 0);
    // The old key cannot read what is left, and the new one finds nothing.
    assert_eq!(
        read_as(&node, &PeerId::random(), &account, &old, &old),
        denied()
    );
}

/// A purge hook that lets the real hook run inside the transaction and then
/// runs a function of the test, once: a `PutIntro` landing in the window between
/// the purge and the commit. With `repurge` off it also
/// drops the after-commit call, as a node without that call would.
struct RacingPurge {
    inner: Arc<CombinedPurge>,
    repurge: bool,
    window: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl DevicePurge for RacingPurge {
    fn purge(
        &self,
        scope: &PurgeScope<'_>,
        account_id: &AccountId,
        device_id: DeviceId,
        key: &DeviceAuthPublicKey,
    ) -> Result<(), RecordStoreError> {
        self.inner.purge(scope, account_id, device_id, key)?;
        if let Some(race) = self.window.lock().unwrap().take() {
            race();
        }
        Ok(())
    }

    fn purged(&self, account_id: &[u8; ACCOUNT_ID_BYTES], device_id: u8) {
        if self.repurge {
            self.inner.purged(account_id, device_id);
        }
    }
}

/// The directory stores and the intro service assembled from their public
/// parts, with a [`RacingPurge`] between the device list store and the real
/// combined hook. Same adapters as `wiring::build_public`.
struct RacingNode {
    _dir: tempfile::TempDir,
    peer: PeerId,
    directory: pigeon_node::directory::DirectoryService,
    intro: Arc<IntroService>,
    racing: Arc<RacingPurge>,
}

/// The challenge book of a racing node on `clock`, with the hedged nonce source of the tests.
fn challenge_book(
    config: &pigeon_node::config::Config,
    clock: &Arc<ManualClock>,
) -> Arc<ChallengeBook> {
    Arc::new(
        ChallengeBook::new(
            config.challenge_limits().unwrap(),
            clock.clone(),
            crate::common::test_nonce_source(),
        )
        .unwrap(),
    )
}

impl RacingNode {
    fn new(repurge: bool) -> Self {
        use clap::Parser as _;
        let dir = tempfile::tempdir().unwrap();
        let config = pigeon_node::config::Config::try_parse_from([
            "pigeon-node",
            "--data-dir",
            dir.path().to_str().unwrap(),
            "--allow-new-identities",
            "--max-identities",
            "10",
        ])
        .unwrap();
        let path = dir.path().join("directory.db");
        let peer = PeerId::random();
        let limits = config.verification_limits().unwrap();
        // A test gate: the product builds its own in `DirectoryStores::open_for`.
        let gate = Arc::new(VerificationGate::for_tests(limits.limit(), limits.queue()));
        let docs = Arc::new(
            SqliteIdentityDocStore::open_with_admission(
                &path,
                NetworkAdmission::public(config.identity_admission.policy().unwrap()),
                gate.clone(),
            )
            .unwrap(),
        );
        let handles = handle_store(&path, &config, &gate);
        let combined = Arc::new(CombinedPurge::new());
        let racing = Arc::new(RacingPurge {
            inner: combined.clone(),
            repurge,
            window: Mutex::new(None),
        });
        let lists = Arc::new(
            SqliteDeviceListStore::open(&path, docs.clone(), racing.clone(), gate.clone()).unwrap(),
        );
        let bundles = Arc::new(
            SqliteBundleStore::open(
                &path,
                docs.clone(),
                lists.clone(),
                &peer,
                config.prekey_limits().unwrap(),
                gate.clone(),
            )
            .unwrap(),
        );
        let profiles =
            Arc::new(SqliteProfileStore::open(&path, docs.clone(), gate.clone()).unwrap());
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let challenges = challenge_book(&config, &clock);
        let intro = Arc::new(
            IntroService::new(
                config.intro_limits().unwrap(),
                IntroStore::open(&dir.path().join("intro.db")).unwrap(),
                IntroPorts {
                    challenges,
                    devices: Arc::new(StoredIntroDevices::new(bundles.clone())),
                    queue_keys: Arc::new(CryptoIntroQueueKeys),
                    verifier: Arc::new(CryptoIntroReadVerifier::new(&peer)),
                    confirm_verifier: Arc::new(CryptoLinkingConfirmVerifier::new(&peer)),
                    intro_confirm_verifier: Arc::new(CryptoIntroConfirmVerifier::new(&peer)),
                    clock,
                },
            )
            .unwrap(),
        );
        combined.bind_intro(intro.clone()).unwrap();
        // The one map of publishes in flight of a node comes from a set of stores
        // (a service cannot make its own); this test wires its stores by hand
        // around the racing purge, so the map comes from a second, idle set on a
        // file of its own.
        let shares_dir = dir.path().join("shares");
        std::fs::create_dir(&shares_dir).unwrap();
        let shares = DirectoryStores::open(
            &shares_dir.join("directory.db"),
            &peer,
            NetworkAdmission::public(config.identity_admission.policy().unwrap()),
            config.prekey_limits().unwrap(),
            handle_setup(&config),
            &gate,
            PublishLimits::of_config(&config).unwrap(),
        )
        .unwrap()
        .publish_shares();
        let directory = pigeon_node::directory::DirectoryService::new(
            pigeon_node::directory::service::ClientIdentityDocs::of(docs),
            lists,
            profiles,
            bundles,
            handles,
            shares,
        );
        Self {
            _dir: dir,
            peer,
            directory,
            intro,
            racing,
        }
    }

    fn send(&self, request: DirectoryRequest) -> DirectoryResponse {
        let requester = pigeon_node::directory::Requester {
            source: Some(SourceKeys::single_level(SourcePrefix::V4(1))),
            at: Instant::now(),
        };
        let Admitted { request, share } = self
            .directory
            .admit(&requester, request)
            .expect("one request at a time is within the share");
        let response = self
            .directory
            .handle(&requester, request)
            .expect("the default gate never drops a test request");
        drop(share);
        response
    }

    fn make_custodian(&self, account: &Account, device: &Device) {
        for request in [
            DirectoryRequest::PublishRecord {
                kind: RecordKind::IdentityDoc,
                record: account.doc(1, &[common::records::SERVED_NETWORK]),
            },
            DirectoryRequest::PublishRecord {
                kind: RecordKind::DeviceList,
                record: account.list_of(1, &[device]),
            },
            DirectoryRequest::PublishBundle(Box::new(account.bundle(device, 1))),
            DirectoryRequest::PublishPrekeys(Box::new(account.batch(&self.peer, device, 1, 5))),
        ] {
            let answer = self.send(request.clone());
            assert!(
                !matches!(answer, DirectoryResponse::Error { .. }),
                "{request:?}: {answer:?}"
            );
        }
    }

    /// Arms the window: a stranger writes one blob to `account`'s device 1.
    fn arm_a_put_in_the_window(&self, account: &Account) {
        let intro = self.intro.clone();
        let account_id = account.account_id_bytes();
        *self.racing.window.lock().unwrap() = Some(Box::new(move || {
            let who = Requester {
                source: SourceKeys::single_level(SourcePrefix::V4(9)),
                peer: PeerId::random(),
            };
            let ReserveOutcome::Ticket(ticket) = intro.reserve(
                &ReserveIntro {
                    account_id,
                    device_id: 1,
                },
                &who,
            ) else {
                panic!("the old holder is still the custodian before the commit");
            };
            let put = PutIntro {
                account_id,
                device_id: 1,
                ticket,
                blob: vec![0xD1; INTRO_BLOB_BYTES],
            };
            assert_eq!(intro.put(&put, &who).unwrap(), PutOutcome::Stored);
        }));
    }

    fn replace_the_key(&self, account: &Account, old: &Device, new: &Device) {
        let answer = self.send(DirectoryRequest::PublishRecord {
            kind: RecordKind::DeviceList,
            record: account.list_revoking(2, &[new], &[old]),
        });
        assert!(
            matches!(answer, DirectoryResponse::PublishRecord { version: 2 }),
            "{answer:?}"
        );
    }
}

/// A blob a stranger left in the queue of device 1 of `account`, straight into
/// the service (the `RacingNode` has no `MailboxV1Service`).
fn leave_a_blob(intro: &IntroService, account: &Account) {
    let who = Requester {
        source: SourceKeys::single_level(SourcePrefix::V4(9)),
        peer: PeerId::random(),
    };
    let ReserveOutcome::Ticket(ticket) = intro.reserve(
        &ReserveIntro {
            account_id: account.account_id_bytes(),
            device_id: 1,
        },
        &who,
    ) else {
        panic!("the node is the custodian");
    };
    let put = PutIntro {
        account_id: account.account_id_bytes(),
        device_id: 1,
        ticket,
        blob: vec![0xD2; INTRO_BLOB_BYTES],
    };
    assert_eq!(intro.put(&put, &who).unwrap(), PutOutcome::Stored);
}

#[test]
fn a_key_change_purges_the_queue_inside_the_transaction_without_the_call_after_it() {
    // The after-commit call is off, so only the purge inside the join's
    // transaction can remove the blob.
    let node = RacingNode::new(false);
    let (account, old, new) = (Account::alice(), Device::new(1), Device::new(1));
    node.make_custodian(&account, &old);
    leave_a_blob(&node.intro, &account);
    assert_eq!(
        node.intro.slice_bytes(QueueKind::Stranger),
        INTRO_BLOB_BYTES as u64
    );
    node.replace_the_key(&account, &old, &new);
    assert_eq!(node.intro.slice_bytes(QueueKind::Stranger), 0);
}

#[test]
fn a_second_binding_of_the_intro_purge_is_refused() {
    let node = IntroNode::new(&[]);
    assert!(node.directory.bind_intro_purge(node.intro.clone()).is_err());
}

#[test]
fn each_device_of_an_account_has_its_own_queue() {
    let node = IntroNode::new(&[]);
    let (account, first, second) = (Account::alice(), Device::new(1), Device::new(2));
    node.publish_account(&account, &[&first, &second]);
    node.publish_prekeys(&account, &first, 1);
    node.publish_prekeys(&account, &second, 1);
    let stranger = PeerId::random();
    write(&node, &stranger, &account, 1, 0xA1);
    write(&node, &stranger, &account, 2, 0xA2);
    write(&node, &stranger, &account, 2, 0xA3);
    let owner = PeerId::random();
    assert_eq!(
        blobs_of(read_as(&node, &owner, &account, &first, &first)),
        [vec![0xA1; INTRO_BLOB_BYTES]]
    );
    assert_eq!(
        blobs_of(read_as(&node, &owner, &account, &second, &second)),
        [vec![0xA2; INTRO_BLOB_BYTES], vec![0xA3; INTRO_BLOB_BYTES]]
    );
    // The key of device 1 does not open the queue of device 2.
    assert_eq!(read_as(&node, &owner, &account, &first, &second), denied());
}

#[test]
fn a_blob_put_between_the_purge_and_the_commit_is_deleted_after_the_commit() {
    let node = RacingNode::new(true);
    let (account, old, new) = (Account::alice(), Device::new(1), Device::new(1));
    node.make_custodian(&account, &old);
    node.arm_a_put_in_the_window(&account);
    node.replace_the_key(&account, &old, &new);
    assert_eq!(node.intro.slice_bytes(QueueKind::Stranger), 0);
}

/// Negative control: without the call after the commit the same race leaves
/// the old key's blob in a queue the new holder of the id would read. It
/// proves the window above is real.
#[test]
fn control_without_the_purge_after_the_commit_the_blob_of_the_window_stays() {
    let node = RacingNode::new(false);
    let (account, old, new) = (Account::alice(), Device::new(1), Device::new(1));
    node.make_custodian(&account, &old);
    node.arm_a_put_in_the_window(&account);
    node.replace_the_key(&account, &old, &new);
    assert_eq!(
        node.intro.slice_bytes(QueueKind::Stranger),
        INTRO_BLOB_BYTES as u64
    );
}

#[test]
fn a_proof_of_another_key_node_device_or_flipped_bit_is_denied_and_the_honest_one_is_not() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    let other_device = Device::new(2);
    node.make_custodian(&account, &device);
    write(&node, &PeerId::random(), &account, 1, 0xE1);
    let client = PeerId::random();

    let attempt = |sign: &dyn Fn(&ChallengeNonce) -> [u8; 64]| {
        let nonce = nonce_of(node.handle(&client, &read_challenge_request(&account, &device)));
        let proof = sign(&nonce);
        node.handle(&client, &read_request(&account, 1, proof, nonce))
    };
    // Another key of the same account.
    assert_eq!(
        attempt(&|nonce| account.intro_read_proof(&other_device, 1, &node.peer, nonce)),
        denied()
    );
    // The right key, signed for another node.
    assert_eq!(
        attempt(&|nonce| account.intro_read_proof(&device, 1, &PeerId::random(), nonce)),
        denied()
    );
    // The right key, signed for another device id.
    assert_eq!(
        attempt(&|nonce| account.intro_read_proof(&device, 2, &node.peer, nonce)),
        denied()
    );
    // The right key, signed for another nonce.
    assert_eq!(
        attempt(&|_| account.intro_read_proof(
            &device,
            1,
            &node.peer,
            &ChallengeNonce::new([3; 32])
        )),
        denied()
    );
    // One flipped bit.
    assert_eq!(
        attempt(&|nonce| {
            let mut proof = account.intro_read_proof(&device, 1, &node.peer, nonce);
            proof[10] ^= 0x01;
            proof
        }),
        denied()
    );
    // Control: the honest proof is served, so the refusals above were the proof.
    assert_eq!(
        blobs_of(attempt(
            &|nonce| account.intro_read_proof(&device, 1, &node.peer, nonce)
        ))
        .len(),
        1
    );
}

#[test]
fn a_challenge_is_spent_by_one_try_and_is_for_the_peer_and_purpose_it_was_issued_for() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    write(&node, &PeerId::random(), &account, 1, 0xE2);
    let (owner, thief) = (PeerId::random(), PeerId::random());

    let nonce = nonce_of(node.handle(&owner, &read_challenge_request(&account, &device)));
    let proof = account.intro_read_proof(&device, 1, &node.peer, &nonce);
    let request = read_request(&account, 1, proof, nonce);
    // Another peer cannot use it, and does not burn it.
    assert_eq!(node.handle(&thief, &request), denied());
    assert_eq!(blobs_of(node.handle(&owner, &request)).len(), 1);
    // Replayed by the owner: spent.
    assert_eq!(node.handle(&owner, &request), denied());

    // A mailbox read challenge for the same 32 bytes is another purpose.
    let queue_bytes = *common::intro_node::queue_key_of(&account, &device).as_bytes();
    let mailbox_nonce = nonce_of(node.handle(
        &owner,
        &Request::Challenge(ChallengeRequest::MailboxRead(
            pigeon_proto::mailbox_id::MailboxId::new(queue_bytes),
        )),
    ));
    let proof = account.intro_read_proof(&device, 1, &node.peer, &mailbox_nonce);
    assert_eq!(
        node.handle(&owner, &read_request(&account, 1, proof, mailbox_nonce)),
        denied()
    );
}

#[test]
fn a_requester_without_an_ip_source_gets_no_ticket_and_stores_nothing() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let client = PeerId::random();
    assert_eq!(
        node.handle_from(&client, None, &reserve_request(&account, 1)),
        denied()
    );
    // A ticket got with a source cannot be spent from a connection without one.
    let ticket = ticket_of(node.handle(&client, &reserve_request(&account, 1)));
    assert_eq!(
        node.handle_from(&client, None, &put_request(&account, 1, ticket, 0xF1)),
        denied()
    );
    assert_eq!(node.intro.slice_bytes(QueueKind::Stranger), 0);
}

#[test]
fn a_put_that_does_not_fit_after_its_ticket_is_quota_exceeded_and_deletes_nothing() {
    // The smallest budget the floor allows: 16 MiB, so a queue holds 256 KiB.
    let node = IntroNode::new(&["--intro-budget-bytes", "16777216"]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let client = PeerId::random();
    let big = |fill: u8, ticket: IntroTicket| {
        Request::PutIntro(PutIntro {
            account_id: account.account_id_bytes(),
            device_id: 1,
            ticket,
            blob: vec![fill; 200 * 1024],
        })
    };
    let first = ticket_of(node.handle(&client, &reserve_request(&account, 1)));
    assert_eq!(node.handle(&client, &big(1, first)), Response::PutIntro);
    let second = ticket_of(node.handle(&client, &reserve_request(&account, 1)));
    assert_eq!(
        node.handle(&client, &big(2, second)),
        Response::Error(ErrorCode::QuotaExceeded)
    );
    assert_eq!(
        node.intro.slice_bytes(QueueKind::Stranger),
        200 * 1024,
        "the full queue kept the first blob"
    );
}

#[test]
fn an_expired_intro_is_never_served_whether_or_not_a_sweep_ran() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    write(&node, &PeerId::random(), &account, 1, 0x11);
    let owner = PeerId::random();

    // Just inside the expiry it is served.
    node.clock.advance(DAY * (EXPIRY_DAYS - 1));
    assert_eq!(
        blobs_of(read_as(&node, &owner, &account, &device, &device)).len(),
        1
    );
    // Past it, with no sweep task running anywhere in this test, it is not.
    node.clock.advance(DAY * 2);
    assert_eq!(
        blobs_of(read_as(&node, &owner, &account, &device, &device)),
        Vec::<Vec<u8>>::new()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_periodic_sweep_deletes_expired_blobs_and_gives_their_budget_back() {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    write(&node, &PeerId::random(), &account, 1, 0x22);
    let sweep = tokio::spawn(run_expiry_sweep(
        node.intro.clone(),
        Duration::from_millis(50),
    ));

    // Several sweeps run and the unexpired blob stays.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        node.intro.slice_bytes(QueueKind::Stranger),
        INTRO_BLOB_BYTES as u64
    );
    // Nobody writes or reads; only the sweep can free the budget.
    node.clock.advance(DAY * (EXPIRY_DAYS + 1));
    let deadline = Instant::now() + common::WAIT;
    while node.intro.slice_bytes(QueueKind::Stranger) != 0 {
        assert!(
            Instant::now() < deadline,
            "the sweep never freed the budget"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    sweep.abort();
}

#[test]
fn a_published_bundle_opens_and_the_close_closes_a_queue_through_the_wired_service() {
    let node = IntroNode::new(&[]);
    // A temporary account: no identity document, no device list, no pool. The
    // publish handler opens its queue with the witness of the signed bundle;
    // the close handler, after the proof check, closes it.
    let invitation = Invitation::now(&node);
    let temporary_id = invitation.temporary_id();
    let client = PeerId::random();
    let reserve = Request::ReserveIntro(ReserveIntro {
        account_id: temporary_id,
        device_id: 1,
    });
    assert_eq!(node.handle(&client, &reserve), denied(), "not open yet");

    assert_eq!(
        invitations::publish(&node, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    let ticket = ticket_of(node.handle(&client, &reserve));
    let put = Request::PutIntro(PutIntro {
        account_id: temporary_id,
        device_id: 1,
        ticket,
        blob: vec![0x33; INTRO_BLOB_BYTES],
    });
    assert_eq!(node.handle(&client, &put), Response::PutIntro);
    assert_eq!(
        node.intro.slice_bytes(QueueKind::Linking),
        INTRO_BLOB_BYTES as u64
    );
    assert_eq!(node.intro.slice_bytes(QueueKind::Stranger), 0);

    // The read of a temporary account is checked from its raw account bytes;
    // the proofs and refusals are `tests/integration/intro_linking.rs`. Here only
    // that a proof nobody signed is still refused.
    let queue = pigeon_crypto::intro_queue_key::intro_queue_key(&temporary_id, 1);
    let nonce = nonce_of(node.handle(
        &client,
        &Request::Challenge(ChallengeRequest::IntroRead(queue)),
    ));
    let read = Request::ReadIntro(ReadIntro {
        account_id: temporary_id,
        device_id: 1,
        auth_proof: [0x44; 64],
        challenge_nonce: nonce,
    });
    assert_eq!(node.handle(&client, &read), denied());

    assert_eq!(
        invitations::close(&node, &invitation),
        Response::CloseLinking
    );
    assert_eq!(node.intro.slice_bytes(QueueKind::Linking), 0);
    assert_eq!(node.handle(&client, &reserve), denied(), "closed again");
}

#[test]
fn the_intro_blobs_survive_a_restart_and_the_temporary_queues_do_not() {
    let first = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    first.make_custodian(&account, &device);
    write(&first, &PeerId::random(), &account, 1, 0x55);
    let invitation = Invitation::now(&first);
    let temporary_id = invitation.temporary_id();
    assert_eq!(
        invitations::publish(&first, invitation.bytes()),
        Response::PublishLinkingBundle
    );
    let client = PeerId::random();
    let ticket = ticket_of(first.handle(
        &client,
        &Request::ReserveIntro(ReserveIntro {
            account_id: temporary_id,
            device_id: 1,
        }),
    ));
    assert_eq!(
        first.handle(
            &client,
            &Request::PutIntro(PutIntro {
                account_id: temporary_id,
                device_id: 1,
                ticket,
                blob: vec![0x66; INTRO_BLOB_BYTES],
            })
        ),
        Response::PutIntro
    );
    let dir = first.into_data_dir();

    // The same data directory, a new process image: a new node identity too, so
    // the read proof is bound to the new peer id.
    let second = IntroNode::in_dir(dir, &[]);
    assert_eq!(
        second.intro.slice_bytes(QueueKind::Stranger),
        INTRO_BLOB_BYTES as u64
    );
    assert_eq!(second.intro.slice_bytes(QueueKind::Linking), 0);
    assert_eq!(
        blobs_of(read_as(
            &second,
            &PeerId::random(),
            &account,
            &device,
            &device
        ))
        .len(),
        1
    );
}

/// The handle store setup of a node configured by `config`, with a clock fixed in time.
fn handle_setup(config: &pigeon_node::config::Config) -> HandleStoreSetup {
    HandleStoreSetup {
        config: config.handles.config(config.max_total_bytes).unwrap(),
        clock: Arc::new(ManualClock::at_unix_secs(1_800_000_000)),
    }
}

/// The handle store of the file at `path`, under the admission policy of `config`.
fn handle_store(
    path: &std::path::Path,
    config: &pigeon_node::config::Config,
    gate: &NodeGate,
) -> Arc<SqliteHandleStore> {
    Arc::new(
        SqliteHandleStore::open(
            path,
            NetworkAdmission::public(config.identity_admission.policy().unwrap()),
            handle_setup(config),
            gate.clone(),
        )
        .unwrap(),
    )
}
