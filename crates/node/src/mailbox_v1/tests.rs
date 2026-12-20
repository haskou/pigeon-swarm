// SPDX-License-Identifier: AGPL-3.0-only
//! The dispatch of `/pigeon/mailbox/1` with real keys, the real challenge book
//! and a real registry: a record is registered, a mailbox is read with the
//! proof of its mailbox key, and every refusal has the one answer shape.

use std::time::Duration;

use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_id::MailboxId,
    mailbox_v1::{
        ChallengeRequest, ErrorCode, IntroQueueKey, IntroTicket, PutIntro, ReadIntro, Register,
        RegistrationRecord, Request, ReserveIntro, Response,
    },
};

use super::*;
use crate::connection_gate::{SourcePrefix, native_source};
use crate::nonce_source::tests::test_source;
use crate::{
    challenge::{ChallengeBook, ChallengeLimits, test_prefixes},
    config::NotifyLimits,
    mailbox_v1::replay::{MemoryConfirmState, ReplayWindow},
    notify::NotifyHub,
    read_auth::MailboxReadAuth,
    registry::{
        Admission, MailboxRegistry as _, MemoryMailboxRegistry,
        tests::{Owner, closed, fresh_write_public_key, open},
    },
    store::{MemoryMailboxStore, StoreLimits, tests::put as store_blob},
};

mod confirm;
mod notify;
mod write;

const LIMITS: ChallengeLimits = ChallengeLimits {
    ttl: Duration::from_secs(30),
    max_outstanding: 16,
    max_per_peer: 8,
    max_per_prefix: 8,
    prefixes: test_prefixes(56),
};

struct Node {
    service: MailboxV1Service,
    registry: Arc<MemoryMailboxRegistry>,
    store: Arc<MemoryMailboxStore>,
    confirms: Arc<MemoryConfirmState>,
    clock: Arc<ManualClock>,
    challenges: Arc<ChallengeBook>,
    /// The notify streams the writes wake.
    notices: NotifyHub,
    local: PeerId,
    remote: PeerId,
}

impl Node {
    fn new(admission: Admission) -> Self {
        let registry = Arc::new(MemoryMailboxRegistry::new());
        let store = Arc::new(MemoryMailboxStore::new(StoreLimits {
            max_total_bytes: 1000,
            max_blobs_per_mailbox: 10,
            mailbox_slots: None,
        }));
        let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
        let challenges =
            Arc::new(ChallengeBook::new(LIMITS, clock.clone(), test_source()).unwrap());
        let reads = MailboxReadAuth::new(registry.clone(), challenges.clone()).unwrap();
        let confirms = Arc::new(MemoryConfirmState::new());
        let notices = NotifyHub::new(NotifyLimits::new(None, 118, 16).unwrap());
        let writes = WriteService::new(WriteParts {
            registry: registry.clone(),
            store: store.clone(),
            confirms: confirms.clone(),
            clock: clock.clone(),
            window: ReplayWindow::default(),
        })
        .unwrap()
        .with_notices(notices.clone());
        Self {
            service: MailboxV1Service::new(
                RegistrationService::new(registry.clone(), admission.policy, clock.clone()),
                Arc::new(reads),
                writes,
                store.clone(),
            ),
            registry,
            store,
            confirms,
            clock,
            challenges,
            notices,
            local: PeerId::random(),
            remote: PeerId::random(),
        }
    }

    fn handle(&self, request: &Request) -> Response {
        self.handle_from(request, false)
    }

    /// Like [`Node::handle`] from a connection that does or does not get
    /// replica treatment.
    fn handle_from(&self, request: &Request, replica_treatment: bool) -> Response {
        self.service.handle(
            Peers {
                local: &self.local,
                remote: &self.remote,
                source: None,
                replica_treatment,
            },
            request,
        )
    }

    /// Like [`Node::handle`] from a connection whose source prefix the gate cut as `source`.
    fn handle_from_source(&self, request: &Request, source: Option<SourcePrefix>) -> Response {
        self.service.handle(
            Peers {
                local: &self.local,
                remote: &self.remote,
                source: source.map(SourceKeys::single_level),
                replica_treatment: false,
            },
            request,
        )
    }

    fn register(&self, record: &MailboxRegistration) -> Response {
        self.handle(&Request::Register(Register::without_token(wire(record))))
    }

    /// A `Register` of `record` from a connection whose source the gate cut as `source`.
    fn register_from(&self, record: &MailboxRegistration, source: SourceKeys) -> Response {
        self.service.handle(
            Peers {
                local: &self.local,
                remote: &self.remote,
                source: Some(source),
                replica_treatment: false,
            },
            &Request::Register(Register::without_token(wire(record))),
        )
    }

    /// The honest read of `owner`: challenge, proof, get.
    fn read(&self, owner: &Owner) -> Response {
        let mailbox_id = owner.id();
        let Response::Challenge { nonce } = self.handle(&Request::Challenge(
            ChallengeRequest::MailboxRead(mailbox_id),
        )) else {
            panic!("no challenge issued");
        };
        self.handle(&Request::Get(Get {
            mailbox_id,
            auth_proof: owner.read_proof(&self.local, &nonce),
            challenge_nonce: nonce,
        }))
    }
}

fn wire(record: &MailboxRegistration) -> RegistrationRecord {
    RegistrationRecord {
        mailbox_public_key: record.mailbox_public_key().serialize(),
        version: record.version(),
        write_public_key: record.write_public_key().serialize(),
        signature: *record.signature().as_bytes(),
    }
}

fn denied() -> Response {
    Response::Error(ErrorCode::Denied)
}

#[test]
fn a_registered_mailbox_is_read_with_the_proof_of_its_mailbox_key() {
    let node = Node::new(open(4));
    let owner = Owner::new();
    assert_eq!(node.register(&owner.record(1)), Response::Register);
    store_blob(node.store.as_ref(), &owner.id(), b"one");
    store_blob(node.store.as_ref(), &owner.id(), b"two");
    assert_eq!(
        node.read(&owner),
        Response::Get {
            blobs: vec![b"one".to_vec(), b"two".to_vec()]
        }
    );
}

#[test]
fn registering_the_same_record_twice_answers_registered_both_times() {
    let node = Node::new(open(4));
    let record = Owner::new().record(1);
    assert_eq!(node.register(&record), Response::Register);
    assert_eq!(node.register(&record), Response::Register);
    assert_eq!(node.registry.mailbox_count().unwrap(), 1);
}

#[test]
fn a_register_counts_a_native_source_at_its_48_for_the_share_of_slots() {
    // 1 024 mailboxes at the default divisor: a share of 16 at a /48.
    let node = Node::new(open(1_024));
    let answers: Vec<_> = (0..20)
        .map(|subnet| {
            node.register_from(
                &Owner::new().record(1),
                native_source(0x2001, 0x0db8, 1, subnet),
            )
        })
        .collect();
    let refused = Response::Error(ErrorCode::QuotaExceeded);
    assert_eq!(
        answers
            .iter()
            .filter(|answer| **answer == Response::Register)
            .count(),
        16
    );
    assert!(answers[16..].iter().all(|answer| *answer == refused));
    assert_eq!(
        node.register_from(&Owner::new().record(1), native_source(0x2001, 0x0db8, 2, 0)),
        Response::Register
    );
}

#[test]
fn a_node_closed_to_new_mailboxes_says_so_and_registers_nobody() {
    let node = Node::new(closed());
    assert_eq!(
        node.register(&Owner::new().record(1)),
        Response::Error(ErrorCode::RegistrationClosed)
    );
    assert_eq!(node.registry.mailbox_count().unwrap(), 0);
}

#[test]
fn over_the_quota_registration_is_an_explicit_error_and_nothing_is_evicted() {
    let node = Node::new(open(1));
    let (first, second) = (Owner::new(), Owner::new());
    assert_eq!(node.register(&first.record(1)), Response::Register);
    assert_eq!(
        node.register(&second.record(1)),
        Response::Error(ErrorCode::QuotaExceeded)
    );
    assert!(matches!(node.read(&first), Response::Get { .. }));
    // A new version of a held mailbox is not a new mailbox: the quota does not apply.
    assert_eq!(node.register(&first.record(2)), Response::Register);
}

#[test]
fn every_refusal_of_a_record_is_the_one_denied_answer() {
    let node = Node::new(open(8));
    let owner = Owner::new();
    let current = owner.record(5);
    assert_eq!(node.register(&current), Response::Register);

    // Below the floor, the held version with other bytes, and a signature of
    // another key all look the same.
    let below_floor = owner.record(4);
    let same_version_other_bytes = owner.record(5);
    let forged = RegistrationRecord {
        signature: *Owner::new().record(6).signature().as_bytes(),
        ..wire(&owner.record(6))
    };
    assert_eq!(node.register(&below_floor), denied());
    assert_eq!(node.register(&same_version_other_bytes), denied());
    assert_eq!(
        node.handle(&Request::Register(Register::without_token(forged))),
        denied()
    );
    // A mailbox the node never held answers a bad signature the same way.
    let unknown = RegistrationRecord {
        signature: *Owner::new().record(1).signature().as_bytes(),
        ..wire(&Owner::new().record(1))
    };
    assert_eq!(
        node.handle(&Request::Register(Register::without_token(unknown))),
        denied()
    );
}

#[test]
fn after_a_removal_the_tombstone_refuses_the_old_record_and_the_next_version_registers() {
    let node = Node::new(open(4));
    let owner = Owner::new();
    let original = owner.record(3);
    assert_eq!(node.register(&original), Response::Register);
    assert!(node.registry.remove(&owner.id()).unwrap());
    // The removed record, its own bytes included, is refused: same answer as
    // any other refusal, so the owner learns it from its own record.
    assert_eq!(node.register(&original), denied());
    assert_eq!(node.read(&owner), denied());
    assert_eq!(node.register(&owner.record(4)), Response::Register);
    assert!(matches!(node.read(&owner), Response::Get { .. }));
}

#[test]
fn a_rotation_moves_the_read_to_the_new_registration_without_changing_the_key() {
    let node = Node::new(open(4));
    let owner = Owner::new();
    assert_eq!(node.register(&owner.record(1)), Response::Register);
    assert_eq!(
        node.register(&owner.record_for(2, &fresh_write_public_key())),
        Response::Register
    );
    assert!(matches!(node.read(&owner), Response::Get { .. }));
}

#[test]
fn an_unknown_mailbox_gets_a_challenge_and_the_same_denial_as_a_bad_proof() {
    let node = Node::new(open(4));
    let registered = Owner::new();
    assert_eq!(node.register(&registered.record(1)), Response::Register);
    let unknown = Owner::new();
    // Both get a challenge; neither a proof by the right key for an unknown
    // mailbox nor a wrong proof for a known one reads anything.
    assert_eq!(node.read(&unknown), denied());
    let mailbox_id = registered.id();
    let Response::Challenge { nonce } = node.handle(&Request::Challenge(
        ChallengeRequest::MailboxRead(mailbox_id),
    )) else {
        panic!("no challenge issued");
    };
    let wrong = Get {
        mailbox_id,
        auth_proof: unknown.read_proof(&node.local, &nonce),
        challenge_nonce: nonce,
    };
    assert_eq!(node.handle(&Request::Get(wrong)), denied());
}

#[test]
fn a_get_with_a_nonce_the_node_never_issued_is_denied() {
    let node = Node::new(open(4));
    let owner = Owner::new();
    assert_eq!(node.register(&owner.record(1)), Response::Register);
    let invented = ChallengeNonce::new([0x42; 32]);
    let get = Get {
        mailbox_id: owner.id(),
        auth_proof: owner.read_proof(&node.local, &invented),
        challenge_nonce: invented,
    };
    assert_eq!(node.handle(&Request::Get(get)), denied());
}

#[test]
fn a_proof_built_for_another_node_is_denied() {
    let node = Node::new(open(4));
    let owner = Owner::new();
    assert_eq!(node.register(&owner.record(1)), Response::Register);
    let Response::Challenge { nonce } = node.handle(&Request::Challenge(
        ChallengeRequest::MailboxRead(owner.id()),
    )) else {
        panic!("no challenge issued");
    };
    let other_node = PeerId::random();
    let get = Get {
        mailbox_id: owner.id(),
        auth_proof: owner.read_proof(&other_node, &nonce),
        challenge_nonce: nonce,
    };
    assert_eq!(node.handle(&Request::Get(get)), denied());
}

#[test]
fn a_challenge_issued_to_one_sender_cannot_be_spent_by_another() {
    let node = Node::new(open(4));
    let owner = Owner::new();
    assert_eq!(node.register(&owner.record(1)), Response::Register);
    // The challenge is issued to `remote`.
    let Response::Challenge { nonce } = node.handle(&Request::Challenge(
        ChallengeRequest::MailboxRead(owner.id()),
    )) else {
        panic!("no challenge issued");
    };
    let get = Get {
        mailbox_id: owner.id(),
        auth_proof: owner.read_proof(&node.local, &nonce),
        challenge_nonce: nonce,
    };
    let thief = PeerId::random();
    let stolen = node.service.handle(
        Peers {
            local: &node.local,
            remote: &thief,
            source: None,
            replica_treatment: false,
        },
        &Request::Get(get),
    );
    assert_eq!(stolen, denied());
    assert!(matches!(
        node.handle(&Request::Get(get)),
        Response::Get { .. }
    ));
}

#[test]
fn a_mailbox_read_challenge_is_counted_under_the_source_prefix_of_the_connection() {
    let node = Node::new(open(4));
    let owner = Owner::new();
    let read = Request::Challenge(ChallengeRequest::MailboxRead(owner.id()));
    let (first, second) = (Some(SourcePrefix::V4(1)), Some(SourcePrefix::V4(2)));

    for _ in 0..2 {
        assert!(matches!(
            node.handle_from_source(&read, first),
            Response::Challenge { .. }
        ));
    }
    assert!(matches!(
        node.handle_from_source(&read, second),
        Response::Challenge { .. }
    ));
    assert!(matches!(
        node.handle_from_source(&read, None),
        Response::Challenge { .. }
    ));

    assert_eq!(node.challenges.open_challenges_for_source(&first), 2);
    assert_eq!(node.challenges.open_challenges_for_source(&second), 1);
    assert_eq!(node.challenges.open_challenges_for_source(&None), 1);
}

#[test]
fn intro_requests_are_denied_and_touch_nothing_without_an_intro_service() {
    let node = Node::new(open(4));
    let owner = Owner::new();
    assert_eq!(node.register(&owner.record(1)), Response::Register);
    let mailbox_id = owner.id();
    let requests = [
        Request::Challenge(ChallengeRequest::IntroRead(IntroQueueKey::new([9; 32]))),
        Request::ReserveIntro(ReserveIntro {
            account_id: [1; 32],
            device_id: 1,
        }),
        Request::PutIntro(PutIntro {
            account_id: [1; 32],
            device_id: 1,
            ticket: IntroTicket::new([2; 32]),
            blob: vec![3; 16],
        }),
        Request::ReadIntro(ReadIntro {
            account_id: [1; 32],
            device_id: 1,
            auth_proof: [4; 64],
            challenge_nonce: ChallengeNonce::new([5; 32]),
        }),
    ];
    for request in requests {
        assert_eq!(node.handle(&request), denied());
    }
    assert_eq!(node.store.blob_count(&MailboxId::new([0; 32])).unwrap(), 0);
    assert_eq!(node.store.blob_count(&mailbox_id).unwrap(), 0);
}

/// ADR 0021 §2.7, §2.8: a service built without a confirm service and without
/// intro queues answers a confirm with a valid proof by the right key `DENIED`
/// and deletes nothing (the production wiring serves both,
/// `tests/integration/mailbox_confirm.rs`).
#[test]
fn both_confirm_kinds_are_denied_on_a_service_without_their_handlers_and_delete_nothing() {
    use pigeon_crypto::{
        device::DeviceId,
        device_auth::DeviceAuthKey,
        intro_confirm_proof::IntroConfirmProof,
        mailbox_confirm_proof::{MailboxConfirmProof, confirm_digest},
        mailbox_key::MailboxKey,
        mailbox_write_proof::BlobDigest,
        mothers,
    };
    use pigeon_proto::mailbox_v1::{
        ConfirmIntro, ConfirmMailbox, IntroBlobName, IntroBlobNames, MailboxBlobDigests,
    };

    let node = Node::new(open(4));
    let mailbox_key = MailboxKey::generate_for_tests().unwrap();
    let record = MailboxRegistration::sign(&mailbox_key, 1, &fresh_write_public_key()).unwrap();
    assert_eq!(node.register(&record), Response::Register);
    let mailbox_id = mailbox_key.public_key().unwrap().mailbox_id();
    store_blob(node.store.as_ref(), &mailbox_id, b"one");
    let digests = MailboxBlobDigests::new(vec![confirm_digest(&BlobDigest::of(b"one"))]).unwrap();
    let confirm_ts_ms = 1_800_000_000_000;
    let proof = MailboxConfirmProof::sign(&mailbox_key, confirm_ts_ms, &digests).unwrap();
    let confirm_mailbox = Request::ConfirmMailbox(ConfirmMailbox {
        mailbox_id,
        confirm_ts_ms,
        digests,
        signature: *proof.as_bytes(),
    });
    assert_eq!(node.handle(&confirm_mailbox), denied());
    assert_eq!(node.store.blob_count(&mailbox_id).unwrap(), 1);

    let device_key = DeviceAuthKey::generate_for_tests().unwrap();
    let account = *mothers::account_keys_a().unwrap().account_id();
    let device = DeviceId::new(1).unwrap();
    let nonce = ChallengeNonce::new([0x2a; 32]);
    let names = IntroBlobNames::new(vec![IntroBlobName::new([0x4e; 32])]).unwrap();
    let intro_proof = IntroConfirmProof::sign(
        &device_key,
        &node.local.to_bytes(),
        &account,
        device,
        &nonce,
        &names,
    )
    .unwrap();
    let confirm_intro = Request::ConfirmIntro(ConfirmIntro {
        account_id: *account.as_bytes(),
        device_id: device.get(),
        names,
        auth_proof: *intro_proof.as_bytes(),
        challenge_nonce: nonce,
    });
    assert_eq!(node.handle(&confirm_intro), denied());
}
