// SPDX-License-Identifier: AGPL-3.0-only
//! The refusals that must cost what the accepted case costs (ADR 0021 sections 2.3,
//! 2.5 and 2.14): a prober that can time a node must not tell from the response
//! time whether the node holds a mailbox.
//!
//! The property is proved by operation counts from `pigeon_crypto::work_count`
//! (feature `test-support`), not by time: the same signature checks, canonical key
//! checks and hashed bytes in every path. Every test has two halves: the reference
//! path has absolute counts pinned, and every other path equals it exactly. The
//! counts belong to the calling thread, so every step runs on the test's thread.
//!
//! Covered: `Register`, `Put` of an unknown mailbox, `ReserveIntro` and `ReadIntro`
//! with a bad proof, the subscribe of a notify stream (ADR 0036 rule 3), and the proof of
//! an account (ADR 0039; its look-ups in memory are counted in `networks::sets`). Not
//! counted: database reads and the cost of one operation, which no gate can resolve on
//! a loaded machine. The stored join must have `StandInDeviceJoin::TYPICAL_DEVICE_COUNT`
//! entries for the counts to be equal.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::{
    client_networks::{
        self,
        support::{ABSENT, ONE, TWO},
    },
    common,
};

use std::{num::NonZeroU64, sync::Arc};

use common::{
    intro_node::IntroNode,
    linking::Temporary,
    mailbox_owner::{Owner, fresh_write_key},
    records::{Account, Device},
};
use libp2p::PeerId;
use pigeon_crypto::{
    admission_token::AdmissionToken,
    device_auth::DeviceAuthKey,
    identity_records::device_join::stand_in::StandInDeviceJoin,
    mailbox_confirm_proof::{MailboxConfirmProof, confirm_digest},
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_proof::BlobDigest,
    network_access_proof::AccessConnection,
    work_count::{self, WorkCounts},
};
use pigeon_node::{
    connection_gate::{SourceKeys, SourcePrefix},
    intro::{
        ConfirmOutcome, ReadOutcome, Requester, ReserveOutcome, adapters::CryptoIntroQueueKeys,
        ports::IntroQueueKeys,
    },
    mailbox_v1::{
        ConfirmParts, ConfirmService, WriteParts, WriteService,
        replay::{MemoryConfirmState, ReplayWindow},
    },
    notify::SubscribeAuth,
    registration::{RegisterDecision, RegistrationService},
    registry::{AdmissionPolicy, MailboxRegistry, MemoryMailboxRegistry},
    store::{MemoryMailboxStore, StoreLimits},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    directory::DirectoryResponse,
    identity_records::NetworkId,
    mailbox_v1::{
        ConfirmIntro, ConfirmMailbox, ErrorCode, INTRO_CONFIRM_DOMAIN, IntroBlobName,
        IntroBlobNames, MailboxBlobDigests, ReadIntro, Register, RegistrationRecord, ReserveIntro,
        Response, node_bound_confirm_fields,
        notify::{IntroNotifySubscribe, MailboxNotifySubscribe, NotifySubscribe},
    },
};

/// The device whose queue most `ReadIntro` cases read.
const INTRO_DEVICE_ID: u8 = 1;
/// A device the custodian account lists but the node holds no prekeys for.
const LISTED_DEVICE_ID: u8 = 2;
/// The node clock of the `Put` fixture, in milliseconds.
const NOW_MS: u64 = 1_800_000_000_000;
/// A big blob: its hash dominates the hashed bytes of a `Put`.
const BIG_BLOB_BYTES: usize = 65_536;
/// A tiny blob: the hashed bytes of a `Put` are almost only the fixed ones, so
/// the count shows the blob follows the hash and the rest does not.
const TINY_BLOB_BYTES: usize = 64;
/// The work of one `Register` at the registry port, whatever its answer: one
/// signature check, and the hash of the mailbox id: 53 = 20 (prefix
/// `pigeon.mailbox-id.v1`) + 33 (serialized mailbox key), ADR 0001 prefix table.
const REGISTER_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 1,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 0,
    hashed_bytes: 53,
};
/// The work of one `Register` that carries an admission token, through the
/// service, whatever its answer: the signature check, the two canonical key
/// checks of the keys the service makes of the request, the hash of the mailbox id
/// (53 bytes) and the hash of the token: 57 = 25 (prefix
/// `pigeon.admission-token.v1`) + 32 (token), ADR 0001 prefix table.
const REGISTER_WITH_TOKEN_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 1,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 2,
    hashed_bytes: 53 + 57,
};
/// The fixed work of a `Put` with a bad proof besides the hash of the blob: one
/// signature check. The mailbox id is not hashed again: the hashed bytes are
/// the blob alone.
const PUT_WORK_WITHOUT_BLOB: WorkCounts = WorkCounts {
    classical_signature_checks: 1,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 0,
    hashed_bytes: 0,
};
/// The work of a `ReadIntro` with a bad proof for a queue of an account (the
/// custodian, a listed device, an unknown account): one signature check, the
/// join decode (or its stand-in, 4 entries: one canonical key check each) and
/// the hash of the queue key: 58 = 25 (prefix `pigeon.intro-queue-key.v1`) + 32
/// (account id) + 1 (device id), ADR 0001 prefix table.
const ACCOUNT_READ_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 1,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 4,
    hashed_bytes: 58,
};

/// The work of a `ReserveIntro` that is answered with a ticket, and of every
/// refusal of it: no signature check (nothing is signed), the custodian lookup
/// (the join decode, or its stand-in, 4 entries: one canonical key check each)
/// and the hash of the queue key: 58 = 25 (prefix `pigeon.intro-queue-key.v1`) +
/// 32 (account id) + 1 (device id), ADR 0001 prefix table. It is the
/// `ACCOUNT_READ_WORK` without the signature check. The limiter, the nonce draw
/// and the charge are not counted (ADR 0021 section 2.14).
const RESERVE_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 0,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 4,
    hashed_bytes: 58,
};
/// The work of a `ConfirmMailbox` with a bad signature, whatever the mailbox:
/// one signature check, and the hash of the mailbox id the confirm proof derives
/// from the key it is verified under (53 bytes, as for `Register`).
const CONFIRM_MAILBOX_WORK: WorkCounts = REGISTER_WORK;
/// The work of a `ConfirmIntro` with a bad proof, whoever owns the queue: the
/// work of a `ReadIntro` with a bad proof (the queue key, the custodian lookup
/// and one signature check over bytes `pigeon-proto` builds without hashing).
const CONFIRM_INTRO_WORK: WorkCounts = ACCOUNT_READ_WORK;
/// The last device of the custodian account: listed, and the node holds no
/// prekeys for it.
const UNSERVED_DEVICE_ID: u8 = 4;
/// Tickets one requester can get for one queue before the limiter refuses: the
/// burst of the per-requester bucket (ADR 0021 section 2.7, default).
const REQUESTER_BURST: usize = 5;
/// Tickets one source prefix can get over all queues before the limiter
/// refuses: the burst of the per-prefix bucket (ADR 0021 section 2.7, default).
const PREFIX_BURST: usize = 20;

/// Runs `work` and returns its result with the operations it did on this
/// thread. Earlier work (fixtures sign and verify too) is dropped first.
fn counted<T>(work: impl FnOnce() -> T) -> (T, WorkCounts) {
    work_count::reset();
    let result = work();
    (result, work_count::take())
}

fn wire(record: &MailboxRegistration) -> RegistrationRecord {
    RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    }
}

/// The request of a client that carries no admission token.
fn without_token(record: RegistrationRecord) -> Register {
    Register::without_token(record)
}

fn open_policy() -> AdmissionPolicy {
    AdmissionPolicy::open(NonZeroU64::new(8).unwrap())
}

fn node_clock() -> Arc<ManualClock> {
    Arc::new(ManualClock::at_unix_secs(NOW_MS / 1000))
}

fn registration_service() -> (Arc<MemoryMailboxRegistry>, RegistrationService) {
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let service = RegistrationService::new(registry.clone(), open_policy(), node_clock());
    (registry, service)
}

#[test]
fn a_refused_register_does_the_signature_work_of_an_accepted_one() {
    let (registry, service) = registration_service();
    let held_owner = Owner::new();
    let held = held_owner.record(2);
    assert_eq!(
        service.register(&without_token(wire(&held)), None),
        RegisterDecision::Registered
    );
    let below_floor = held_owner.record(1);
    let other_bytes = held_owner.record(2);
    assert_ne!(held.signature(), other_bytes.signature());
    let removed_owner = Owner::new();
    let removed = removed_owner.record(3);
    assert_eq!(
        service.register(&without_token(wire(&removed)), None),
        RegisterDecision::Registered
    );
    assert!(registry.remove(&removed.mailbox_id()).unwrap());

    // The answers first: every refusal is `DENIED`, the repeat is accepted.
    assert_eq!(
        service.register(&without_token(wire(&held)), None),
        RegisterDecision::AlreadyRegistered
    );
    for refused in [&below_floor, &other_bytes, &removed] {
        assert_eq!(
            service.register(&without_token(wire(refused)), None),
            RegisterDecision::Denied
        );
    }

    // Counted at the registry, where the rule lives: through the service every
    // request also pays for the canonical check of its keys, which is the same
    // for all of them and would hide a skipped signature check.
    let admission = crate::common::admission_under(open_policy());
    let reference = counted(|| registry.register(&held, admission).unwrap()).1;
    assert_eq!(
        reference, REGISTER_WORK,
        "the held record again (reference)"
    );
    for (name, refused) in [
        ("version below the floor", &below_floor),
        ("same version, other bytes", &other_bytes),
        ("tombstone floor", &removed),
    ] {
        let (_, work) = counted(|| registry.register(refused, admission).unwrap());
        assert_eq!(work, reference, "register: {name}");
    }
}

/// A record for the id of `record` at the next version whose signature is the
/// one of `record`: a real signature that does not cover these fields.
fn forged_next_version(record: &MailboxRegistration) -> MailboxRegistration {
    MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        record.version() + 1,
        &record.write_public_key().serialize(),
        record.signature().as_bytes(),
    )
    .unwrap()
}

#[test]
fn a_bad_signature_does_the_work_of_an_accepted_register_for_a_held_and_an_unknown_id() {
    let (registry, service) = registration_service();
    let held = Owner::new().record(2);
    assert_eq!(
        service.register(&without_token(wire(&held)), None),
        RegisterDecision::Registered
    );
    let for_held_id = forged_next_version(&held);
    let for_unknown_id = forged_next_version(&Owner::new().record(1));
    for forged in [&for_held_id, &for_unknown_id] {
        assert_eq!(
            service.register(&without_token(wire(forged)), None),
            RegisterDecision::Denied
        );
    }
    let admission = crate::common::admission_under(open_policy());
    for (name, forged) in [
        ("bad signature, held id", &for_held_id),
        ("bad signature, unknown id", &for_unknown_id),
    ] {
        let (_, work) = counted(|| registry.register(forged, admission).unwrap());
        assert_eq!(work, REGISTER_WORK, "register: {name}");
    }
}

fn token_policy(max_mailboxes: u64) -> AdmissionPolicy {
    AdmissionPolicy::Token {
        max_mailboxes: NonZeroU64::new(max_mailboxes).unwrap(),
    }
}

fn with_token(record: &MailboxRegistration, token: &AdmissionToken) -> Register {
    Register {
        record: wire(record),
        admission_token: Some(token.to_wire()),
    }
}

/// A token that the registry holds until `expires_at_ms`.
fn issued(registry: &MemoryMailboxRegistry, expires_at_ms: u64) -> AdmissionToken {
    let token = crate::common::new_admission_token();
    registry.add_token(token.hash(), expires_at_ms);
    token
}

/// A `Register` that carries a token does the same work whatever the answer
/// (ADR 0021 sections 2.3.1 and 2.14): the token is hashed before anything is
/// looked up, so the count does not tell an unknown, a spent, an expired and a
/// revoked token from a good one, a full node from a free one, or a new mailbox
/// from a held one. A request with no token hashes none and is not compared.
#[test]
fn a_register_with_a_token_does_the_work_of_an_accepted_one_whatever_the_answer() {
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let clock = node_clock();
    let service = RegistrationService::new(registry.clone(), token_policy(8), clock);
    let full = RegistrationService::new(registry.clone(), token_policy(1), node_clock());
    let good = NOW_MS + 3_600_000;
    let held_owner = Owner::new();
    let held = held_owner.record(1);
    let accepted = issued(&registry, good);

    // The answers first.
    assert_eq!(
        service.register(&with_token(&held, &accepted), None),
        RegisterDecision::Registered
    );
    let spent = issued(&registry, good);
    assert_eq!(
        service.register(&with_token(&Owner::new().record(1), &spent), None),
        RegisterDecision::Registered
    );
    let expired = issued(&registry, NOW_MS);
    let revoked = issued(&registry, good);
    assert!(registry.revoke_token(&revoked.hash()));
    let unknown = crate::common::new_admission_token();
    let for_full = issued(&registry, good);
    let for_update = issued(&registry, good);
    let forged = forged_next_version(&Owner::new().record(1));

    // Every request is built before the counting starts: the fixtures sign too.
    let fresh = || Owner::new().record(1);
    let good_token = issued(&registry, good);
    let for_forged = issued(&registry, good);
    let cases: Vec<(&str, &RegistrationService, Register, RegisterDecision)> = vec![
        (
            "a good token (reference)",
            &service,
            with_token(&fresh(), &good_token),
            RegisterDecision::Registered,
        ),
        (
            "an unknown token",
            &service,
            with_token(&fresh(), &unknown),
            RegisterDecision::Closed,
        ),
        (
            "a spent token",
            &service,
            with_token(&fresh(), &spent),
            RegisterDecision::Closed,
        ),
        (
            "an expired token",
            &service,
            with_token(&fresh(), &expired),
            RegisterDecision::Closed,
        ),
        (
            "a revoked token",
            &service,
            with_token(&fresh(), &revoked),
            RegisterDecision::Closed,
        ),
        (
            "a full node",
            &full,
            with_token(&fresh(), &for_full),
            RegisterDecision::QuotaExceeded,
        ),
        (
            "a new version of a held mailbox",
            &service,
            with_token(&held_owner.record(2), &for_update),
            RegisterDecision::Registered,
        ),
        (
            "a bad signature",
            &service,
            with_token(&forged, &for_forged),
            RegisterDecision::Denied,
        ),
    ];
    let mut reference = None;
    for (name, service, request, answer) in cases {
        let (decision, work) = counted(|| service.register(&request, None));
        assert_eq!(decision, answer, "{name}");
        let reference = *reference.get_or_insert_with(|| {
            assert_eq!(work, REGISTER_WITH_TOKEN_WORK, "{name} (reference)");
            work
        });
        assert_eq!(work, reference, "register with a token: {name}");
    }
}

fn write_service(registry: Arc<MemoryMailboxRegistry>) -> WriteService {
    WriteService::new(WriteParts {
        registry,
        store: Arc::new(MemoryMailboxStore::new(StoreLimits {
            max_total_bytes: 1 << 30,
            max_blobs_per_mailbox: 10,
            mailbox_slots: None,
        })),
        confirms: Arc::new(MemoryConfirmState::new()),
        clock: Arc::new(ManualClock::at_unix_secs(NOW_MS / 1000)),
        window: ReplayWindow::default(),
    })
    .unwrap()
}

fn is_denied(response: &Response) -> bool {
    matches!(response, Response::Error(ErrorCode::Denied))
}

/// The work of a `Put` with a bad proof for a blob of `blob_bytes`.
fn put_work(blob_bytes: usize) -> WorkCounts {
    WorkCounts {
        hashed_bytes: PUT_WORK_WITHOUT_BLOB.hashed_bytes + blob_bytes,
        ..PUT_WORK_WITHOUT_BLOB
    }
}

/// The `Put` of an unknown mailbox against a bad proof for a known one, for a
/// blob of `blob_bytes`: both hash the blob and check one signature (the
/// unknown one against the stand-in key), and the hashed bytes follow the blob.
fn assert_unknown_put_does_the_work_of_a_bad_proof(blob_bytes: usize) {
    let (registry, registration) = registration_service();
    let known = Owner::new();
    assert_eq!(
        registration.register(&without_token(wire(&known.record(1))), None),
        RegisterDecision::Registered
    );
    let service = write_service(registry);
    let blob = vec![0xA5; blob_bytes];
    // Signed by a key that is not the registered one: a hash and a failing
    // verification, the reference.
    let bad_proof = known.put_signed_by(&fresh_write_key(), &blob, NOW_MS);
    let unknown = Owner::new().put(&blob, NOW_MS);

    let (response, reference) = counted(|| service.put(false, &bad_proof));
    assert!(is_denied(&response));
    assert_eq!(
        reference,
        put_work(blob_bytes),
        "put: bad proof, known mailbox (reference), {blob_bytes} byte blob"
    );
    let (response, work) = counted(|| service.put(false, &unknown));
    assert!(is_denied(&response));
    assert_eq!(
        work, reference,
        "put: unknown mailbox, {blob_bytes} byte blob"
    );
}

/// The hashed bytes of the blob are in the count, so a `Put` that skipped the
/// hash falls short by the size of the blob.
#[test]
fn a_put_of_an_unknown_mailbox_does_the_hash_work_of_a_bad_proof() {
    assert_unknown_put_does_the_work_of_a_bad_proof(BIG_BLOB_BYTES);
}

/// With a tiny blob the fixed work is the whole count, so a `Put` that hashed
/// but skipped the signature check (or the key check) differs in its own count,
/// which the big blob cannot make plainer.
#[test]
fn a_put_of_an_unknown_mailbox_does_the_signature_work_of_a_bad_proof() {
    assert_unknown_put_does_the_work_of_a_bad_proof(TINY_BLOB_BYTES);
}

/// A signer of a `ReadIntro` proof: the node it names and the challenge nonce
/// in, the 64 proof bytes out.
type ProofSigner<'a> = Box<dyn Fn(&PeerId, &ChallengeNonce) -> [u8; 64] + 'a>;

/// The confirm of the blob `b"processed"`, signed by `key` for `mailbox_id`
/// (the mailbox's own key or another one), at the fixture's time.
fn confirm_mailbox(
    key: &MailboxKey,
    mailbox_id: pigeon_proto::mailbox_id::MailboxId,
) -> ConfirmMailbox {
    let digests =
        MailboxBlobDigests::new(vec![confirm_digest(&BlobDigest::of(b"processed"))]).unwrap();
    let signature = *MailboxConfirmProof::sign(key, NOW_MS, &digests)
        .unwrap()
        .as_bytes();
    ConfirmMailbox {
        mailbox_id,
        confirm_ts_ms: NOW_MS,
        digests,
        signature,
    }
}

/// A `ConfirmMailbox` for an unknown mailbox and for a tombstoned one is verified against the
/// stand-in mailbox key, so it costs the work of a bad signature for a registered mailbox, the
/// reference, exactly. Planted-bug control: an unknown mailbox answered `DENIED` before the
/// verify checks no signature and hashes no key, and the count differs.
#[test]
fn confirm_for_an_unknown_a_tombstoned_and_a_bad_signature_mailbox_costs_the_work_of_the_bad_signature_reference()
 {
    let (registry, registration) = registration_service();
    let register = |key: &MailboxKey| {
        let record =
            MailboxRegistration::sign(key, 1, &fresh_write_key().public_key().unwrap()).unwrap();
        assert_eq!(
            registration.register(&without_token(wire(&record)), None),
            RegisterDecision::Registered
        );
        key.public_key().unwrap().mailbox_id()
    };
    let (known_key, tombstoned_key) = (
        MailboxKey::generate_for_tests().unwrap(),
        MailboxKey::generate_for_tests().unwrap(),
    );
    let known = register(&known_key);
    let tombstoned = register(&tombstoned_key);
    assert!(registry.remove(&tombstoned).unwrap());
    let unknown_key = MailboxKey::generate_for_tests().unwrap();
    let unknown = unknown_key.public_key().unwrap().mailbox_id();
    let service = ConfirmService::new(ConfirmParts {
        registry: registry.clone(),
        confirms: Arc::new(MemoryConfirmState::new()),
        clock: Arc::new(ManualClock::at_unix_secs(NOW_MS / 1000)),
        window: ReplayWindow::default(),
    })
    .unwrap();
    let stranger = MailboxKey::generate_for_tests().unwrap();
    // Each signed by its own id's key where it has one, so only the missing
    // registration refuses the unknown and the tombstoned confirm.
    let bad_signature = confirm_mailbox(&stranger, known);
    let cases = [
        ("unknown mailbox", confirm_mailbox(&unknown_key, unknown)),
        (
            "tombstoned mailbox",
            confirm_mailbox(&tombstoned_key, tombstoned),
        ),
        ("signature by another key", bad_signature.clone()),
    ];

    let (response, reference) = counted(|| service.confirm(&bad_signature));
    assert!(is_denied(&response));
    assert_eq!(
        reference, CONFIRM_MAILBOX_WORK,
        "confirm: bad signature, registered mailbox (reference)"
    );
    for (name, request) in &cases {
        let (response, work) = counted(|| service.confirm(request));
        assert!(is_denied(&response), "{name}");
        assert_eq!(work, reference, "confirm: {name}");
    }
    // Control: the mailbox's own key is applied.
    assert_eq!(
        service.confirm(&confirm_mailbox(&known_key, known)),
        Response::ConfirmMailbox
    );
}

/// One queue a `ReadIntro` case reads: the 32 account bytes and the device id
/// of the request, the proof of the key the queue is bound to (where the case
/// has one) and a proof of a key it is not bound to.
struct ReadTarget<'a> {
    account_bytes: [u8; 32],
    device_id: u8,
    right_proof: ProofSigner<'a>,
    wrong_proof: ProofSigner<'a>,
}

impl<'a> ReadTarget<'a> {
    /// A queue of a stored `account`: `right` is the device the queue is
    /// bound to, `wrong` a device it is not bound to.
    fn stored(
        account_bytes: [u8; 32],
        device_id: u8,
        account: &'a Account,
        right: &'a Device,
        wrong: &'a Device,
    ) -> Self {
        Self {
            account_bytes,
            device_id,
            right_proof: Box::new(move |node, nonce| {
                account.intro_read_proof(right, device_id, node, nonce)
            }),
            wrong_proof: Box::new(move |node, nonce| {
                account.intro_read_proof(wrong, device_id, node, nonce)
            }),
        }
    }

    /// The temporary linking queue of `temporary`: the right proof is the one
    /// `TemporaryIdentity::sign_intro_read` signs, the wrong one is a fresh key
    /// signing for the same account bytes.
    fn temporary(temporary: &'a Temporary, wrong_key: &'a DeviceAuthKey) -> Self {
        Self {
            account_bytes: temporary.id(),
            device_id: INTRO_DEVICE_ID,
            right_proof: Box::new(move |node, nonce| temporary.read_proof(node, nonce)),
            wrong_proof: Box::new(move |node, nonce| {
                temporary.foreign_read_proof(wrong_key, INTRO_DEVICE_ID, node, nonce)
            }),
        }
    }
}

/// `count` read requests for `target`, each on its own fresh challenge for its
/// own peer and each carrying the wrong proof of the target, a key the queue is
/// not bound to. They are made before the counting starts, so the counted work
/// is the `read` call alone (the challenge is redeemed inside it, as in
/// production).
fn bad_proof_reads(
    node: &IntroNode,
    target: &ReadTarget<'_>,
    count: usize,
) -> Vec<(ReadIntro, PeerId)> {
    let queue = CryptoIntroQueueKeys.queue_key(&target.account_bytes, target.device_id);
    (0..count)
        .map(|_| {
            let reader = PeerId::random();
            let nonce = node
                .intro
                .issue_read_challenge(&queue, &crate::common::asker(&reader))
                .unwrap();
            let auth_proof = (target.wrong_proof)(&node.peer, &nonce);
            let request = ReadIntro {
                account_id: target.account_bytes,
                device_id: target.device_id,
                auth_proof,
                challenge_nonce: nonce,
            };
            (request, reader)
        })
        .collect()
}

/// A `ReadIntro` with a bad proof costs one signature check and the same lookup
/// work, whoever owns the queue (ADR 0021 sections 2.4 and 2.7): the custodian
/// lookup of a hit reads the database and decodes the join, a miss decodes the
/// stand-in join, a linking queue is a map hit that makes the custodian lookup
/// anyway and drops it. All four equal the pinned count: the linking queue's
/// equalisation is part of the property, so a linking queue that skipped it
/// differs by the key checks of the join.
#[test]
fn a_read_intro_with_a_bad_proof_does_the_same_work_for_every_queue_owner() {
    let node = IntroNode::new(&[]);
    let alice = Account::alice();
    // The node is the custodian of device 1 of `alice`; the others are listed (a
    // join and a bundle) but the node holds no prekeys for them.
    // The list has 4 devices on purpose: as many as the stand-in join of the
    // custodian lookup (the decode costs one key check per entry, so a list of
    // another size would decode in proportion and the counts would differ: the
    // residual of ADR 0021 section 2.14). Planted bugs: removing the stand-in,
    // its decode or the linking lookup changes a count. Removing only a
    // database read changes no count: the custodian queue reads the
    // `device_lists` and pool rows, an unknown or linking queue reads the
    // `IdentityDoc` row (a miss) and 2 pool rows, and the `StandInListRecord`
    // copy and `peek` is not counted either.
    let custodian_device = Device::new(INTRO_DEVICE_ID);
    let other_devices: Vec<Device> = (LISTED_DEVICE_ID..)
        .take(StandInDeviceJoin::TYPICAL_DEVICE_COUNT - 1)
        .map(Device::new)
        .collect();
    let mut all_devices = vec![&custodian_device];
    all_devices.extend(&other_devices);
    node.publish_account(&alice, &all_devices);
    node.publish_prekeys(&alice, &custodian_device, 1);
    // A temporary linking account: no record, only a queue bound by the witness
    // of a real signed bundle (ADR 0025 section 2.6.2, A37). Its good
    // proof is the one `TemporaryIdentity::sign_intro_read` signs.
    let temporary = Temporary::new();
    node.intro.open_linking_queue(&temporary.witness);
    let wrong_device = Device::new(INTRO_DEVICE_ID);
    let wrong_key = DeviceAuthKey::generate_for_tests().unwrap();

    let custodian = ReadTarget::stored(
        alice.account_id_bytes(),
        INTRO_DEVICE_ID,
        &alice,
        &custodian_device,
        &wrong_device,
    );
    let listed = ReadTarget::stored(
        alice.account_id_bytes(),
        LISTED_DEVICE_ID,
        &alice,
        &wrong_device,
        &wrong_device,
    );
    // An account this node has never heard of. The proof is made by `alice`
    // whatever the account bytes of the request: a signature check of a
    // well-formed proof costs the same for any message, and the stand-in key
    // rejects it as a bound key would.
    let unknown = ReadTarget::stored(
        [0x5C; 32],
        INTRO_DEVICE_ID,
        &alice,
        &wrong_device,
        &wrong_device,
    );
    let linking = ReadTarget::temporary(&temporary, &wrong_key);

    // The answers first: the fixtures are what they claim to be. The proof of
    // the right device reads a custodian queue and a linking queue; a bad proof
    // is `Denied` on all four.
    for target in [&custodian, &linking] {
        let (request, reader) = good_read(&node, target);
        assert!(matches!(
            node.intro.read(&request, &reader).unwrap(),
            ReadOutcome::Blobs(_)
        ));
    }
    for target in [&custodian, &listed, &unknown, &linking] {
        let (request, reader) = bad_proof_reads(&node, target, 1).remove(0);
        assert_eq!(
            node.intro.read(&request, &reader).unwrap(),
            ReadOutcome::Denied
        );
    }

    // Each read is made before the counting starts; the counted work is the
    // `read` call alone.
    let reads_of = |target: &ReadTarget<'_>| bad_proof_reads(&node, target, 1).remove(0);
    let work_of = |target: &ReadTarget<'_>| {
        let (request, reader) = reads_of(target);
        let (outcome, work) = counted(|| node.intro.read(&request, &reader).unwrap());
        assert_eq!(outcome, ReadOutcome::Denied);
        work
    };
    let custodian_work = work_of(&custodian);
    assert_eq!(
        custodian_work, ACCOUNT_READ_WORK,
        "read intro: bad proof, custodian (reference)"
    );
    assert_eq!(
        work_of(&listed),
        custodian_work,
        "read intro: bad proof, listed, not custodian"
    );
    assert_eq!(
        work_of(&unknown),
        custodian_work,
        "read intro: unknown account"
    );
    assert_eq!(
        work_of(&linking),
        custodian_work,
        "read intro: bad proof, linking queue"
    );
}

/// One queue a `ReserveIntro` names: the account bytes and the device id.
#[derive(Clone, Copy)]
struct ReserveQueue {
    account_id: [u8; 32],
    device_id: u8,
}

/// A node that is the custodian of the devices 1 to 3 of `alice` (a 4-device
/// join, the size of the stand-in join, so the lookup counts are equal: the
/// residual of ADR 0021 section 2.14), lists the device 4 without prekeys, is
/// the custodian of one device of `bob`, and holds one linking queue.
struct ReserveFixture {
    node: IntroNode,
    alice: Account,
    bob: Account,
    temporary: Temporary,
}

impl ReserveFixture {
    fn new() -> Self {
        let node = IntroNode::new(&[]);
        let alice = Account::alice();
        let devices: Vec<Device> = (INTRO_DEVICE_ID..)
            .take(StandInDeviceJoin::TYPICAL_DEVICE_COUNT)
            .map(Device::new)
            .collect();
        node.publish_account(&alice, &devices.iter().collect::<Vec<_>>());
        for served in &devices[..devices.len() - 1] {
            node.publish_prekeys(&alice, served, 1);
        }
        let bob = Account::bob();
        node.make_custodian(&bob, &Device::new(INTRO_DEVICE_ID));
        let temporary = Temporary::new();
        node.intro.open_linking_queue(&temporary.witness);
        Self {
            node,
            alice,
            bob,
            temporary,
        }
    }

    fn alice_device(&self, device_id: u8) -> ReserveQueue {
        ReserveQueue {
            account_id: self.alice.account_id_bytes(),
            device_id,
        }
    }

    /// The queue every case measures its reference on.
    fn custodian_queue(&self) -> ReserveQueue {
        self.alice_device(INTRO_DEVICE_ID)
    }

    /// A listed device the node holds no prekeys for.
    fn unserved_queue(&self) -> ReserveQueue {
        self.alice_device(UNSERVED_DEVICE_ID)
    }

    /// An account the node has never heard of.
    fn unknown_queue() -> ReserveQueue {
        ReserveQueue {
            account_id: [0x5C; 32],
            device_id: INTRO_DEVICE_ID,
        }
    }

    fn linking_queue(&self) -> ReserveQueue {
        ReserveQueue {
            account_id: self.temporary.id(),
            device_id: INTRO_DEVICE_ID,
        }
    }

    /// Four queues the node is the custodian of: `PREFIX_BURST` tickets over
    /// them, `REQUESTER_BURST` each, spend the burst of one source prefix.
    fn custodian_queues(&self) -> [ReserveQueue; PREFIX_BURST / REQUESTER_BURST] {
        [
            self.alice_device(1),
            self.alice_device(2),
            self.alice_device(3),
            ReserveQueue {
                account_id: self.bob.account_id_bytes(),
                device_id: INTRO_DEVICE_ID,
            },
        ]
    }

    /// A different peer id every call, so the challenge book's share per peer
    /// never evicts a ticket; the limiter keys on the prefix alone.
    fn requester(prefix: u32) -> Requester {
        Requester {
            source: SourceKeys::single_level(SourcePrefix::V4(prefix)),
            peer: PeerId::random(),
        }
    }

    fn reserve(&self, prefix: u32, queue: ReserveQueue) -> ReserveOutcome {
        self.node.intro.reserve(
            &ReserveIntro {
                account_id: queue.account_id,
                device_id: queue.device_id,
            },
            &Self::requester(prefix),
        )
    }

    /// The `ReserveIntro` alone is counted: the request is made before.
    fn counted_reserve(&self, prefix: u32, queue: ReserveQueue) -> (ReserveOutcome, WorkCounts) {
        let who = Self::requester(prefix);
        let request = ReserveIntro {
            account_id: queue.account_id,
            device_id: queue.device_id,
        };
        counted(|| self.node.intro.reserve(&request, &who))
    }

    /// Gets `count` tickets for `queue` from `prefix`.
    fn spend(&self, prefix: u32, queue: ReserveQueue, count: usize) {
        for _ in 0..count {
            assert!(matches!(
                self.reserve(prefix, queue),
                ReserveOutcome::Ticket(_)
            ));
        }
    }

    /// The reference: a ticket on the custodian queue from a prefix no case
    /// spends. Its absolute counts are pinned, so an all-zero or all-equal
    /// mutant cannot pass.
    fn reference_work(&self) -> WorkCounts {
        let (outcome, work) = self.counted_reserve(REFERENCE_PREFIX, self.custodian_queue());
        assert!(matches!(outcome, ReserveOutcome::Ticket(_)));
        assert_eq!(work, RESERVE_WORK, "reserve: ticket, custodian (reference)");
        work
    }

    /// `queue` from `prefix` is refused with the same answer as every refusal
    /// and costs what the reference costs.
    fn assert_refusal_costs(
        &self,
        reference: WorkCounts,
        prefix: u32,
        queue: ReserveQueue,
        name: &str,
    ) {
        let (outcome, work) = self.counted_reserve(prefix, queue);
        assert_eq!(outcome, ReserveOutcome::Denied, "reserve: {name}");
        assert_eq!(work, reference, "reserve: {name}");
    }
}

/// The prefix the reference ticket comes from: no case spends its buckets.
const REFERENCE_PREFIX: u32 = 1;
/// The prefix a case spends buckets of.
const SPENT_PREFIX: u32 = 2;
/// A prefix with full buckets.
const FRESH_PREFIX: u32 = 3;

/// A ticket on a linking queue costs the custodian lookup of an account it has
/// no join for and drops the answer (`queue_owner` of `intro/service.rs`), so
/// it equals a ticket on a custodian queue, which has the counts pinned.
#[test]
fn a_reserve_ticket_costs_the_same_on_a_linking_queue_as_on_a_custodian_queue() {
    let fixture = ReserveFixture::new();
    let reference = fixture.reference_work();
    let (outcome, work) = fixture.counted_reserve(FRESH_PREFIX, fixture.linking_queue());
    assert!(matches!(outcome, ReserveOutcome::Ticket(_)));
    assert_eq!(work, reference, "reserve: ticket, linking queue");
}

/// The limiter refusal of a queue that has a custodian pays the custodian
/// lookup like the ticket it refuses (ADR 0021 section 2.14).
#[test]
fn a_reserve_over_the_queue_burst_does_the_work_of_a_ticket() {
    let fixture = ReserveFixture::new();
    let reference = fixture.reference_work();
    fixture.spend(SPENT_PREFIX, fixture.custodian_queue(), REQUESTER_BURST);
    fixture.assert_refusal_costs(
        reference,
        SPENT_PREFIX,
        fixture.custodian_queue(),
        "over the burst of the queue",
    );
}

/// The limiter refusal of a device the node holds no prekeys for pays the same
/// lookup. The buckets of such a queue never fill (an entry follows a ticket,
/// and a ticket follows the custodian lookup), so the only limit that reaches
/// it is the burst of the source prefix, spent on other queues.
#[test]
fn a_reserve_over_the_prefix_burst_does_the_work_of_a_ticket_on_every_queue() {
    let fixture = ReserveFixture::new();
    let reference = fixture.reference_work();
    for queue in fixture.custodian_queues() {
        fixture.spend(SPENT_PREFIX, queue, REQUESTER_BURST);
    }
    for (name, queue) in [
        (
            "over the burst of the prefix, custodian",
            fixture.custodian_queue(),
        ),
        (
            "over the burst of the prefix, unserved device",
            fixture.unserved_queue(),
        ),
        (
            "over the burst of the prefix, unknown account",
            ReserveFixture::unknown_queue(),
        ),
        (
            "over the burst of the prefix, linking queue",
            fixture.linking_queue(),
        ),
    ] {
        fixture.assert_refusal_costs(reference, SPENT_PREFIX, queue, name);
    }
}

#[test]
fn a_reserve_for_a_listed_device_without_prekeys_does_the_work_of_a_ticket() {
    let fixture = ReserveFixture::new();
    let reference = fixture.reference_work();
    fixture.assert_refusal_costs(
        reference,
        FRESH_PREFIX,
        fixture.unserved_queue(),
        "listed, no prekeys",
    );
}

#[test]
fn a_reserve_for_an_unknown_account_does_the_work_of_a_ticket() {
    let fixture = ReserveFixture::new();
    let reference = fixture.reference_work();
    fixture.assert_refusal_costs(
        reference,
        FRESH_PREFIX,
        ReserveFixture::unknown_queue(),
        "unknown account",
    );
}

/// A read request with the proof of the key the queue is bound to.
fn good_read(node: &IntroNode, target: &ReadTarget<'_>) -> (ReadIntro, PeerId) {
    let queue = CryptoIntroQueueKeys.queue_key(&target.account_bytes, target.device_id);
    let reader = PeerId::random();
    let nonce: ChallengeNonce = node
        .intro
        .issue_read_challenge(&queue, &crate::common::asker(&reader))
        .unwrap();
    let auth_proof = (target.right_proof)(&node.peer, &nonce);
    let request = ReadIntro {
        account_id: target.account_bytes,
        device_id: target.device_id,
        auth_proof,
        challenge_nonce: nonce,
    };
    (request, reader)
}

/// `ConfirmIntro` requests for the queue (`account_bytes`, `device_id`), each on
/// its own fresh challenge for its own peer and each signed by `wrong`, a device
/// key the queue is not owned by: the real signature over the bytes of
/// `pigeon-proto` for this node, so only the key differs from an honest one.
fn bad_proof_confirms(
    node: &IntroNode,
    account_bytes: [u8; 32],
    device_id: u8,
    wrong: &DeviceAuthKey,
    count: usize,
) -> Vec<(ConfirmIntro, PeerId)> {
    let queue = CryptoIntroQueueKeys.queue_key(&account_bytes, device_id);
    let names = IntroBlobNames::new(vec![IntroBlobName::new([0x4e; 32])]).unwrap();
    (0..count)
        .map(|_| {
            let reader = PeerId::random();
            let nonce = node
                .intro
                .issue_read_challenge(&queue, &crate::common::asker(&reader))
                .unwrap();
            let signed =
                node_bound_confirm_fields(&node.peer.to_bytes(), &queue, &nonce, &names).unwrap();
            let request = ConfirmIntro {
                account_id: account_bytes,
                device_id,
                names: names.clone(),
                auth_proof: *wrong
                    .sign_for_tests(INTRO_CONFIRM_DOMAIN, &signed)
                    .unwrap()
                    .as_bytes(),
                challenge_nonce: nonce,
            };
            (request, reader)
        })
        .collect()
}

/// A `ConfirmIntro` with a bad proof costs the same work for a queue this node
/// is the custodian of (the reference), a device the node lists without prekeys,
/// an unknown account and a temporary linking queue, whose binding the confirm
/// does not read (it has no custodian key, so it is checked against the stand-in
/// key like an unknown account). The 4-device join matches the stand-in join, as
/// for `ReadIntro`.
#[test]
fn a_confirm_intro_with_a_bad_proof_does_the_same_work_for_every_queue_owner() {
    let node = IntroNode::new(&[]);
    let alice = Account::alice();
    let custodian_device = Device::new(INTRO_DEVICE_ID);
    let other_devices: Vec<Device> = (LISTED_DEVICE_ID..)
        .take(StandInDeviceJoin::TYPICAL_DEVICE_COUNT - 1)
        .map(Device::new)
        .collect();
    let mut all_devices = vec![&custodian_device];
    all_devices.extend(&other_devices);
    node.publish_account(&alice, &all_devices);
    node.publish_prekeys(&alice, &custodian_device, 1);
    let temporary = Temporary::new();
    node.intro.open_linking_queue(&temporary.witness);
    let wrong = DeviceAuthKey::generate_for_tests().unwrap();
    let cases = [
        (
            "listed, not custodian",
            alice.account_id_bytes(),
            LISTED_DEVICE_ID,
        ),
        ("unknown account", [0x5C; 32], INTRO_DEVICE_ID),
        ("linking queue", temporary.id(), INTRO_DEVICE_ID),
    ];
    let work_of = |account_bytes: [u8; 32], device_id: u8| {
        let (request, reader) =
            bad_proof_confirms(&node, account_bytes, device_id, &wrong, 1).remove(0);
        let (outcome, work) = counted(|| node.intro.confirm_intro(&request, &reader).unwrap());
        assert_eq!(outcome, ConfirmOutcome::Denied);
        work
    };
    let reference = work_of(alice.account_id_bytes(), INTRO_DEVICE_ID);
    assert_eq!(
        reference, CONFIRM_INTRO_WORK,
        "confirm intro: bad proof, custodian (reference)"
    );
    for (name, account_bytes, device_id) in cases {
        assert_eq!(
            work_of(account_bytes, device_id),
            reference,
            "confirm intro: bad proof, {name}"
        );
    }
}

/// The work of a notify subscribe for an intro queue, whatever its answer: one
/// signature check and the custodian lookup (the join decode, or its stand-in, 4
/// entries: one canonical key check each). The queue key is not hashed: the
/// subscribe names the account and the device, and nothing is looked up by the
/// queue key (ADR 0036 rule 3 item 3).
const INTRO_SUBSCRIBE_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 1,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 4,
    hashed_bytes: 0,
};
/// The work of a notify subscribe for a mailbox, whatever its answer: the work of
/// a `Register`, one signature check and the hash of the mailbox id.
const MAILBOX_SUBSCRIBE_WORK: WorkCounts = REGISTER_WORK;

fn intro_subscribe(bytes: &[u8]) -> NotifySubscribe {
    NotifySubscribe::Intro(IntroNotifySubscribe::from_array(bytes.try_into().unwrap()))
}

fn mailbox_subscribe(bytes: &[u8]) -> NotifySubscribe {
    NotifySubscribe::Mailbox(MailboxNotifySubscribe::from_array(
        bytes.try_into().unwrap(),
    ))
}

/// A subscribe for an intro queue is verified with one work whoever owns the queue and whether or not the proof is good: the custodian
/// with the right and the wrong device, a listed device the node holds no
/// prekeys for, an unknown account, a temporary linking account, and the device
/// ids outside 1 to 127 (the custodian lookup of such an id is made for device 1,
/// so the work does not tell them apart).
#[test]
fn an_intro_subscribe_does_the_same_work_for_every_queue_and_every_proof() {
    let node = IntroNode::new(&[]);
    let alice = Account::alice();
    let custodian_device = Device::new(INTRO_DEVICE_ID);
    let other_devices: Vec<Device> = (LISTED_DEVICE_ID..)
        .take(StandInDeviceJoin::TYPICAL_DEVICE_COUNT - 1)
        .map(Device::new)
        .collect();
    let mut all_devices = vec![&custodian_device];
    all_devices.extend(&other_devices);
    node.publish_account(&alice, &all_devices);
    node.publish_prekeys(&alice, &custodian_device, 1);
    let temporary = Temporary::new();
    node.intro.open_linking_queue(&temporary.witness);
    let wrong_device = Device::new(INTRO_DEVICE_ID);
    let auth =
        SubscribeAuth::new(&node.peer, node.store.clone(), Some(node.intro.clone())).unwrap();
    let nonce = ChallengeNonce::new([0x42; 32]);
    let signed = |device: &Device, device_id: u8| {
        intro_subscribe(&alice.intro_notify_subscribe(device, device_id, &node.peer, &nonce))
    };
    // A subscribe whose account and device bytes are the ones named and whose
    // proof is a well-formed signature that no key of the node holds.
    let unbound = |account_id: [u8; 32], device_id: u8| {
        let mut bytes =
            alice.intro_notify_subscribe(&wrong_device, INTRO_DEVICE_ID, &node.peer, &nonce);
        bytes[..32].copy_from_slice(&account_id);
        bytes[32] = device_id;
        intro_subscribe(&bytes)
    };

    let reference = signed(&wrong_device, INTRO_DEVICE_ID);
    assert!(auth.verify(&reference, &nonce).is_none());
    // Made before the counting starts: signing verifies too.
    let own = signed(&custodian_device, INTRO_DEVICE_ID);
    let (accepted, reference_work) = counted(|| auth.verify(&own, &nonce));
    assert!(
        accepted.is_some(),
        "control: the custodian's own proof is accepted"
    );
    assert_eq!(reference_work, INTRO_SUBSCRIBE_WORK, "accepted (reference)");

    let cases = [
        ("custodian, wrong device", reference),
        (
            "listed device, no prekeys",
            signed(&wrong_device, LISTED_DEVICE_ID),
        ),
        ("unserved device", signed(&wrong_device, UNSERVED_DEVICE_ID)),
        ("unknown account", unbound([0x5C; 32], INTRO_DEVICE_ID)),
        ("linking account", unbound(temporary.id(), INTRO_DEVICE_ID)),
        ("device 0", unbound(alice.account_id_bytes(), 0)),
        ("device 128", unbound(alice.account_id_bytes(), 128)),
        ("device 255", unbound(alice.account_id_bytes(), 255)),
    ];
    for (name, subscribe) in &cases {
        let (verdict, work) = counted(|| auth.verify(subscribe, &nonce));
        assert!(verdict.is_none(), "{name}");
        assert_eq!(work, reference_work, "intro subscribe: {name}");
    }
}

/// A subscribe for a mailbox is verified with the work of a `Register`, whether
/// the id is held, unknown or removed and whether the proof is good or not.
#[test]
fn a_mailbox_subscribe_does_the_same_work_for_every_id_and_every_proof() {
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let admission = crate::common::admission_under(open_policy());
    let (held, removed, stranger) = (Owner::new(), Owner::new(), Owner::new());
    registry.register(&held.record(1), admission).unwrap();
    registry.register(&removed.record(1), admission).unwrap();
    assert!(registry.remove(&removed.id()).unwrap());
    let node = PeerId::random();
    let auth = SubscribeAuth::new(&node, registry, None).unwrap();
    let nonce = ChallengeNonce::new([0x24; 32]);
    let own = |owner: &Owner| mailbox_subscribe(&owner.notify_subscribe(&node, &nonce));
    // The proof of `signer` under the id of `named`.
    let forged = |named: &Owner, signer: &Owner| {
        let mut bytes = signer.notify_subscribe(&node, &nonce);
        bytes[..32].copy_from_slice(named.id().as_bytes());
        mailbox_subscribe(&bytes)
    };

    let held_own = own(&held);
    let (accepted, reference) = counted(|| auth.verify(&held_own, &nonce));
    assert!(
        accepted.is_some(),
        "control: the holder's own proof is accepted"
    );
    assert_eq!(reference, MAILBOX_SUBSCRIBE_WORK, "accepted (reference)");
    let cases = [
        ("held id, another key", forged(&held, &stranger)),
        ("unknown id, its own key", own(&stranger)),
        ("removed id, its own key", own(&removed)),
    ];
    for (name, subscribe) in &cases {
        let (verdict, work) = counted(|| auth.verify(subscribe, &nonce));
        assert!(verdict.is_none(), "{name}");
        assert_eq!(work, reference, "mailbox subscribe: {name}");
    }
}

/// The work of a `ProveAccess` over an open challenge, whatever its answer: one
/// signature check, and nothing that depends on the account.
const PROVE_ACCESS_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 1,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 1,
    hashed_bytes: 0,
};

/// The answer to a proof of `account` by `device` on a connection in `network`, with
/// one bit of the signature changed when it is `spoiled`.
fn proof_of_an_account(
    node: &IntroNode,
    network: &str,
    (account, device): (&Account, &Device),
    spoiled: bool,
) -> (DirectoryResponse, WorkCounts) {
    let proofs = node.mailbox.account_proofs().unwrap();
    let client = common::test_keypair().public().to_peer_id();
    let nonce = proofs
        .challenge(&account.account_id_bytes(), &common::asker(&client))
        .unwrap();
    let network = NetworkId::new(network.as_bytes().to_vec()).unwrap();
    let connection = AccessConnection {
        network_id: &network,
        node_peer_id: &node.peer.to_bytes(),
        client_peer_id: &client.to_bytes(),
    };
    let mut proof = account.access_proof(device, &connection, &nonce);
    proof.signature[0] ^= u8::from(spoiled);
    let networks = node.networks.as_ref().unwrap();
    counted(|| {
        let device = proofs.check(&network, &client, &proof);
        networks.proof_answer(Some(&network), &proof, device.as_ref())
    })
}

#[test]
fn a_proof_of_an_account_does_the_same_work_whatever_the_node_knows() {
    let (alice, bob, device) = (Account::alice(), Account::bob(), Device::new(1));
    let mut node = client_networks::support::node();
    client_networks::support::fill_account(&node, ONE, &alice, &device);
    node.networks = None;
    let node = node.with_networks();
    let nothing = DirectoryResponse::ProveAccess {
        networks: Vec::new(),
        incomplete: false,
    };
    for (name, network, who, spoiled) in [
        ("a failed proof of a member", ONE, (&alice, &device), true),
        ("a failed proof of nobody", ONE, (&bob, &device), true),
        ("an unknown account", ONE, (&bob, &device), false),
        ("a key of nobody", ONE, (&alice, &Device::new(1)), false),
        ("a network he is not in", TWO, (&alice, &device), false),
        (
            "a network that is not there",
            ABSENT,
            (&alice, &device),
            false,
        ),
    ] {
        let (answer, work) = proof_of_an_account(&node, network, who, spoiled);
        assert_eq!(
            (answer, work),
            (nothing.clone(), PROVE_ACCESS_WORK),
            "{name}"
        );
    }
}
