// SPDX-License-Identifier: AGPL-3.0-only
//! Measures what ADR 0021 section 2.14 asks the node card to measure: the cost
//! of one `Put` that the node refuses at its most expensive point, with the
//! symbols of the ADR (`t_dec(B)`, `t_sha(B)`, `t_xv`), and the worst case per
//! second that the formula gives at the connection limits. It prints numbers;
//! run it on demand, in release mode, on the machine whose figures you want:
//!
//! `./dev cargo test --release -p pigeon-node --test integration -- write_cost:: --ignored --nocapture`
//!
//! The figures that the ADR records come from this test. A second test, not
//! ignored, runs each measured operation once so the measurement cannot rot.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use common::{
    intro_node::{IntroNode, reserve_request},
    mailbox_owner::{Owner, fresh_write_key, seed_blob},
    records::{Account, Device},
};
use libp2p::PeerId;
use pigeon_crypto::{
    error::MailboxRegistrationError,
    intro_queue_key::intro_queue_key,
    mailbox_confirm_proof::{MailboxConfirmProof, confirm_digest},
    mailbox_key::MailboxKey,
    mailbox_registration::MailboxRegistration,
    mailbox_write_proof::{BlobDigest, MailboxWriteProof},
};
use pigeon_node::{
    intro::ConfirmOutcome,
    mailbox_v1::{
        ConfirmParts, ConfirmService, WriteParts, WriteService,
        replay::{MemoryConfirmState, ReplayWindow},
    },
    registration::AdmissionPolicy,
    registry::{MailboxRegistry as _, MemoryMailboxRegistry, RegisterOutcome, RegisterRefusal},
    store::{MailboxStore as _, MemoryMailboxStore, PutOutcome, SqliteMailboxStore, StoreLimits},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::mailbox_v1::{
    ConfirmIntro, ConfirmMailbox, ErrorCode, IntroBlobName, IntroBlobNames, MailboxBlobDigests,
    Put, Request, Response, intro_confirm_signed_bytes,
    limits::{MAX_BLOB_BYTES, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES, MAX_REQUEST_BYTES},
};
use rusqlite::Connection;

/// The largest blob: the 256 KiB bucket of spec section 4.5.
const LARGEST_BLOB_BYTES: usize = 262_144;
/// Connections a node accepts at once (`--max-incoming-connections`) and the
/// requests per second each may sustain (`--requests-per-second`): the defaults
/// that the worst case of ADR 0021 section 2.14 multiplies.
const CONNECTIONS: u32 = 512;
const REQUESTS_PER_SECOND: u32 = 10;
/// The node clock of the fixture, in milliseconds.
const NOW_MS: u64 = 1_800_000_000_000;

/// The median of `runs` timings of `work`: robust against one slow run.
fn median(runs: u32, mut work: impl FnMut()) -> Duration {
    let mut timings: Vec<Duration> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            work();
            start.elapsed()
        })
        .collect();
    timings.sort();
    timings[timings.len() / 2]
}

/// A write of `blob_bytes` to a registered mailbox, and a service that holds it.
struct Fixture {
    service: WriteService,
    registered: Put,
    unknown: Put,
    encoded: Vec<u8>,
    blob: Vec<u8>,
}

fn make_fixture(blob_bytes: usize) -> Fixture {
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let owner = Owner::new();
    registry
        .register(
            &owner.record(1),
            AdmissionPolicy::Open {
                max_mailboxes: std::num::NonZeroU64::new(4).unwrap(),
            },
        )
        .unwrap();
    let blob = vec![0xA5; blob_bytes];
    // Signed by a key that is not the registered one: the refusal that costs
    // the node the most (a decode, a lookup, a hash and a verification).
    let registered = owner.put_signed_by(&fresh_write_key(), &blob, NOW_MS);
    let unknown = Owner::new().put(&blob, NOW_MS);
    let encoded = Request::Put(registered.clone()).encode().unwrap();
    let service = WriteService::new(WriteParts {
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
    .unwrap();
    Fixture {
        service,
        registered,
        unknown,
        encoded,
        blob,
    }
}

#[test]
fn each_measured_operation_runs_on_a_largest_blob() {
    const { assert!(LARGEST_BLOB_BYTES <= MAX_BLOB_BYTES) };
    let fixture = make_fixture(LARGEST_BLOB_BYTES);
    assert!(fixture.encoded.len() <= MAX_REQUEST_BYTES);
    assert!(Request::decode(&fixture.encoded).is_ok());
    assert_eq!(
        BlobDigest::of(&fixture.blob),
        BlobDigest::of(&fixture.registered.blob)
    );
    // An honest proof verifies; the fixture's refused ones do not.
    let owner = Owner::new();
    let key = fresh_write_key();
    let proof = MailboxWriteProof::sign(&key, &owner.id(), NOW_MS, &fixture.blob).unwrap();
    assert!(
        proof
            .verify(
                &key.public_key().unwrap(),
                &owner.id(),
                &BlobDigest::of(&fixture.blob)
            )
            .is_ok()
    );
    for put in [&fixture.registered, &fixture.unknown] {
        assert_eq!(
            fixture.service.put(false, put),
            pigeon_proto::mailbox_v1::Response::Error(pigeon_proto::mailbox_v1::ErrorCode::Denied)
        );
    }
}

#[test]
#[ignore = "prints timings; run on demand"]
fn the_cost_of_a_write_refused_at_its_most_expensive_point_is_reported() {
    let fixture = make_fixture(LARGEST_BLOB_BYTES);
    let small = make_fixture(4096);

    let t_dec = median(200, || {
        let _ = Request::decode(&fixture.encoded).unwrap();
    });
    let t_sha = median(200, || {
        let _ = BlobDigest::of(&fixture.blob);
    });
    let t_sha_small = median(200, || {
        let _ = BlobDigest::of(&small.blob);
    });

    let owner = Owner::new();
    let key = fresh_write_key();
    let public_key = key.public_key().unwrap();
    let digest = BlobDigest::of(&fixture.blob);
    let proof = MailboxWriteProof::sign(&key, &owner.id(), NOW_MS, &fixture.blob).unwrap();
    let t_xv = median(1000, || {
        proof.verify(&public_key, &owner.id(), &digest).unwrap();
    });

    let refused_at_signature = median(200, || {
        let _ = fixture.service.put(false, &fixture.registered);
    });
    let refused_unknown = median(200, || {
        let _ = fixture.service.put(false, &fixture.unknown);
    });

    // ADR 0021 section 2.14: per node, connections x requests per second x the
    // most expensive refusal, t_dec(B) + t_sha(B) + t_xv, for the largest B.
    let per_request = t_dec + t_sha + t_xv;
    let worst_case = per_request * (CONNECTIONS * REQUESTS_PER_SECOND);

    println!("blob {LARGEST_BLOB_BYTES} bytes, median of N runs, release build");
    println!("t_dec(262144)  Request::decode of a Put           {t_dec:?}");
    println!("t_sha(262144)  BlobDigest::of                      {t_sha:?}");
    println!("t_sha(4096)    BlobDigest::of                      {t_sha_small:?}");
    println!("t_xv           MailboxWriteProof::verify           {t_xv:?}");
    println!("WriteService::put, bad signature (t_reg + t_sha + t_xv)  {refused_at_signature:?}");
    println!("WriteService::put, unknown mailbox (t_reg)               {refused_unknown:?}");
    println!(
        "t_dec + t_sha + t_xv                                    {per_request:?} per refused request"
    );
    println!(
        "{CONNECTIONS} x {REQUESTS_PER_SECOND} x (t_dec + t_sha + t_xv) = {:.3} CPU-seconds per second",
        worst_case.as_secs_f64()
    );
}

/// How many accepted records the on-demand measurement registers: one fresh
/// mailbox each.
const REGISTER_RUNS: usize = 300;
/// The same count in the test that runs on every gate (PS-1227, SL-HOLD-PS1227
/// L1). Each run is a real-key `Register` with a commit of the node's `SQLite`
/// file per phase; the 300 of the report took a minute on a disk-backed
/// temporary directory. The smoke test needs the outcomes, not a stable median:
/// every run asserts the outcome it names, and the test asserts that every
/// phase ran this many times. A large real registry is walked by
/// `registry_lookup_work`.
const SMOKE_REGISTER_RUNS: usize = 5;

/// A mailbox quota no measurement reaches.
fn roomy_admission() -> AdmissionPolicy {
    AdmissionPolicy::Open {
        max_mailboxes: std::num::NonZeroU64::new(1_000_000).unwrap(),
    }
}

/// The median of `timings`, which are consumed.
fn median_of(mut timings: Vec<Duration>) -> Duration {
    timings.sort();
    timings[timings.len() / 2]
}

/// `record` with the signature of `signed`, which is another record: a real
/// signature that does not cover these fields.
fn with_signature_of(
    record: &MailboxRegistration,
    signed: &MailboxRegistration,
) -> MailboxRegistration {
    MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        record.version(),
        &record.write_public_key().serialize(),
        signed.signature().as_bytes(),
    )
    .unwrap()
}

/// The medians of a `Register` the node accepts, one whose signature does not
/// verify and one refused for the version floor, each on a registry of the
/// node's own `SQLite` file.
struct RegisterCosts {
    accepted: Duration,
    replaced: Duration,
    bad_signature: Duration,
    floor_refusal: Duration,
    /// How many registers each of the four medians timed.
    accepted_runs: usize,
    replaced_runs: usize,
    bad_signature_runs: usize,
    floor_refusal_runs: usize,
}

/// Times `runs` registers of each kind, one fresh mailbox per run.
fn measure_register_costs(runs: usize) -> RegisterCosts {
    let directory = tempfile::tempdir().unwrap();
    let store = SqliteMailboxStore::open(
        &directory.path().join("mailboxes.db"),
        StoreLimits {
            max_total_bytes: u64::MAX,
            max_blobs_per_mailbox: 10,
            mailbox_slots: None,
        },
    )
    .unwrap();
    let admission = roomy_admission();
    let mut owners: Vec<Owner> = (0..runs).map(|_| Owner::new()).collect();
    let (accepted, accepted_runs) = median_and_count(
        owners
            .iter()
            .map(|owner| {
                let record = owner.record(1);
                let start = Instant::now();
                let outcome = store.register(&record, admission).unwrap();
                let elapsed = start.elapsed();
                assert_eq!(outcome, RegisterOutcome::Registered);
                elapsed
            })
            .collect(),
    );
    // The mailboxes above hold version 1. A forged signature on version 2 is
    // refused at the signature whatever the order of the checks.
    let (bad_signature, bad_signature_runs) = median_and_count(
        owners
            .iter()
            .map(|owner| {
                let forged = with_signature_of(&owner.record(2), &owner.record(1));
                let start = Instant::now();
                let outcome = store.register(&forged, admission).unwrap();
                let elapsed = start.elapsed();
                assert_eq!(
                    outcome,
                    RegisterOutcome::Refused(RegisterRefusal::Record(
                        MailboxRegistrationError::InvalidSignature
                    ))
                );
                elapsed
            })
            .collect(),
    );
    // A rotated write key signs version 1 again: a valid signature on the held
    // version with other bytes, refused at the floor whatever the order.
    let (floor_refusal, floor_refusal_runs) = median_and_count(
        owners
            .iter_mut()
            .map(|owner| {
                owner.rotate_write_key();
                let other_bytes = owner.record(1);
                let start = Instant::now();
                let outcome = store.register(&other_bytes, admission).unwrap();
                let elapsed = start.elapsed();
                assert_eq!(
                    outcome,
                    RegisterOutcome::Refused(RegisterRefusal::Record(
                        MailboxRegistrationError::SameVersionOtherBytes
                    ))
                );
                elapsed
            })
            .collect(),
    );
    // A higher version of a held record is the other accepted write: a replace.
    let (replaced, replaced_runs) = median_and_count(
        owners
            .iter()
            .map(|owner| {
                let record = owner.record(2);
                let start = Instant::now();
                let outcome = store.register(&record, admission).unwrap();
                let elapsed = start.elapsed();
                assert_eq!(outcome, RegisterOutcome::Updated);
                elapsed
            })
            .collect(),
    );
    RegisterCosts {
        accepted,
        replaced,
        bad_signature,
        floor_refusal,
        accepted_runs,
        replaced_runs,
        bad_signature_runs,
        floor_refusal_runs,
    }
}

/// The median of an accepted `Register` on the in-memory registry: the
/// signature check and the map insert, with no database commit.
fn measure_accepted_in_memory() -> Duration {
    let registry = MemoryMailboxRegistry::new();
    let admission = roomy_admission();
    let owners: Vec<Owner> = (0..REGISTER_RUNS).map(|_| Owner::new()).collect();
    median_of(
        owners
            .iter()
            .map(|owner| {
                let record = owner.record(1);
                let start = Instant::now();
                let outcome = registry.register(&record, admission).unwrap();
                let elapsed = start.elapsed();
                assert_eq!(outcome, RegisterOutcome::Registered);
                elapsed
            })
            .collect(),
    )
}

#[test]
fn each_measured_register_runs_with_the_outcome_it_names() {
    // The asserts inside the measurement are the test: an accepted record is
    // registered, the two refusals are refused, a higher version replaces.
    let costs = measure_register_costs(SMOKE_REGISTER_RUNS);
    for runs in [
        costs.accepted_runs,
        costs.bad_signature_runs,
        costs.floor_refusal_runs,
        costs.replaced_runs,
    ] {
        assert_eq!(runs, SMOKE_REGISTER_RUNS);
    }
}

#[test]
#[ignore = "prints timings; run on demand, in release mode"]
fn the_cost_of_a_register_is_reported_for_an_accepted_record_and_two_refusals() {
    let costs = measure_register_costs(REGISTER_RUNS);
    println!("Register on the SQLite registry, median of {REGISTER_RUNS} runs, release build");
    println!(
        "accepted (new mailbox)                  {:?}",
        costs.accepted
    );
    println!(
        "accepted replace (higher version)       {:?}",
        costs.replaced
    );
    println!(
        "bad signature                            {:?}",
        costs.bad_signature
    );
    println!(
        "refused for the version floor            {:?}",
        costs.floor_refusal
    );
    println!(
        "accepted, in-memory registry (no commit) {:?}",
        measure_accepted_in_memory()
    );
}

/// `Register` job slots at the default of `--max-mailbox-register-jobs`: the
/// threads that commit at once in the saturation measurement.
const REGISTER_SLOTS: usize = 16;
/// Accepted `Put`s and `Get`s one measurement of the saturated store times in the
/// on-demand report (the figures ADR 0021 records).
const CONTACT_RUNS: usize = 100;
/// The same count in the test that runs on every gate. Each saturated `Put` and
/// `Get` waits for the store behind the `REGISTER_SLOTS` committing threads (about
/// half a second each in a debug build), so the hundred of the report took more
/// than the 120 s timeout of nextest. The smoke test needs the outcomes, not a
/// stable median: every one of these runs asserts the response it names.
const SMOKE_CONTACT_RUNS: usize = 5;

/// A node's own `SQLite` store on a fresh file, roomy enough that no quota binds.
fn roomy_store(directory: &tempfile::TempDir) -> Arc<SqliteMailboxStore> {
    Arc::new(
        SqliteMailboxStore::open(
            &directory.path().join("mailboxes.db"),
            StoreLimits {
                max_total_bytes: u64::MAX,
                max_blobs_per_mailbox: 10_000,
                mailbox_slots: None,
            },
        )
        .unwrap(),
    )
}

/// A write service over `store` as both its registry and its blob store.
fn write_service_over(store: &Arc<SqliteMailboxStore>) -> WriteService {
    WriteService::new(WriteParts {
        registry: store.clone(),
        store: store.clone(),
        confirms: store.clone(),
        clock: Arc::new(ManualClock::at_unix_secs(NOW_MS / 1000)),
        window: ReplayWindow::default(),
    })
    .unwrap()
}

/// `count` signed `Put`s of `blob_bytes` each into the mailbox of `owner`, every
/// blob different so none is a repeat.
fn distinct_puts(owner: &Owner, count: usize, blob_bytes: usize) -> Vec<Put> {
    (0..count)
        .map(|index| {
            let mut blob = vec![0xA5; blob_bytes];
            blob[..8].copy_from_slice(&(index as u64).to_be_bytes());
            owner.put(&blob, NOW_MS)
        })
        .collect()
}

/// The median of an accepted contact `Put` on the `SQLite` store (`t_w` of
/// ADR 0021 section 2.14 with the checks before it): one commit, which is
/// bound by the fsync of the disk the file lives on.
fn measure_contact_put(blob_bytes: usize) -> Duration {
    let directory = tempfile::tempdir().unwrap();
    let store = roomy_store(&directory);
    let owner = Owner::new();
    store.register(&owner.record(1), roomy_admission()).unwrap();
    let service = write_service_over(&store);
    let puts = distinct_puts(&owner, CONTACT_RUNS, blob_bytes);
    median_of(
        puts.iter()
            .map(|put| {
                let start = Instant::now();
                let response = service.put(false, put);
                let elapsed = start.elapsed();
                assert_eq!(response, Response::Put);
                elapsed
            })
            .collect(),
    )
}

/// Accepted commits one mailbox takes before a saturation worker moves to a
/// fresh mailbox: the insert and fourteen replaces, under the burst of sixteen
/// that bounds the commits of one mailbox (ADR 0021 section 2.3). A worker that
/// rotated one mailbox forever would meet `CommitRate` at its seventeenth commit,
/// and a test that tolerated it would stop measuring the saturation.
const COMMITS_PER_OWNER: u64 = 15;

/// The medians of a `Put` of 4 KiB and of the store read a `Get` makes, with
/// the store idle and while every `Register` slot commits accepted writes
/// (an insert of a fresh mailbox, then replaces of it) without pause.
struct ContactCosts {
    put_idle: Duration,
    get_idle: Duration,
    put_saturated: Duration,
    get_saturated: Duration,
    /// How many accepted `Put`s and `Get`s each of the four medians timed.
    put_idle_runs: usize,
    get_idle_runs: usize,
    put_saturated_runs: usize,
    get_saturated_runs: usize,
    inserts_committed: usize,
    replaces_committed: usize,
}

/// The median of `timings` and how many timings it is of.
fn median_and_count(timings: Vec<Duration>) -> (Duration, usize) {
    let count = timings.len();
    (median_of(timings), count)
}

/// Times `runs` accepted `Put`s and `Get`s on the idle store and again on the
/// saturated one.
fn measure_contact_costs_under_register_saturation(runs: usize) -> ContactCosts {
    const BLOB_BYTES: usize = 4_096;
    let directory = tempfile::tempdir().unwrap();
    let store = roomy_store(&directory);
    let admission = roomy_admission();
    let reader = Owner::new();
    store.register(&reader.record(1), admission).unwrap();
    let service = write_service_over(&store);
    // Idle: the same number of puts and gets the saturated run does.
    let idle_puts = distinct_puts(&reader, runs, BLOB_BYTES);
    let (put_idle, put_idle_runs) = median_and_count(
        idle_puts
            .iter()
            .map(|put| {
                let start = Instant::now();
                assert_eq!(service.put(false, put), Response::Put);
                start.elapsed()
            })
            .collect(),
    );
    let get = || {
        let start = Instant::now();
        let blobs = store
            .get(&reader.id(), MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES)
            .unwrap();
        let read = blobs.len();
        assert!(read > 0, "the Get reads the blobs that were stored");
        start.elapsed()
    };
    let (get_idle, get_idle_runs) = median_and_count((0..runs).map(|_| get()).collect());

    let stop = Arc::new(AtomicBool::new(false));
    let inserted = Arc::new(AtomicUsize::new(0));
    let committed = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..REGISTER_SLOTS)
        .map(|_| {
            let store = store.clone();
            let (stop, inserted, committed) = (stop.clone(), inserted.clone(), committed.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let owner = Owner::new();
                    assert_eq!(
                        store.register(&owner.record(1), roomy_admission()).unwrap(),
                        RegisterOutcome::Registered
                    );
                    inserted.fetch_add(1, Ordering::Relaxed);
                    for version in 2..=COMMITS_PER_OWNER {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let record = owner.record(version);
                        assert_eq!(
                            store.register(&record, roomy_admission()).unwrap(),
                            RegisterOutcome::Updated
                        );
                        committed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })
        })
        .collect();
    // The saturated puts are other blobs of the same mailbox, so they are as
    // accepted as the idle ones.
    let saturated_puts: Vec<Put> = (0..runs)
        .map(|index| {
            let mut blob = vec![0xA5; BLOB_BYTES];
            blob[..8].copy_from_slice(&((runs + index) as u64).to_be_bytes());
            reader.put(&blob, NOW_MS)
        })
        .collect();
    let (put_saturated, put_saturated_runs) = median_and_count(
        saturated_puts
            .iter()
            .map(|put| {
                let start = Instant::now();
                assert_eq!(service.put(false, put), Response::Put);
                start.elapsed()
            })
            .collect(),
    );
    let (get_saturated, get_saturated_runs) = median_and_count((0..runs).map(|_| get()).collect());
    stop.store(true, Ordering::Relaxed);
    for worker in workers {
        worker.join().unwrap();
    }
    ContactCosts {
        put_idle,
        get_idle,
        put_saturated,
        get_saturated,
        put_idle_runs,
        get_idle_runs,
        put_saturated_runs,
        get_saturated_runs,
        inserts_committed: inserted.load(Ordering::Relaxed),
        replaces_committed: committed.load(Ordering::Relaxed),
    }
}

/// The median of the refusal of a `ReserveIntro` for a device the node does not
/// serve: the custodian lookup `t_cust`, which the Key custody row of ADR 0021
/// section 4 prices.
fn measure_reserve_refusal() -> Duration {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let client = PeerId::random();
    let request = reserve_request(&account, 2);
    assert_eq!(
        node.handle(&client, &request),
        Response::Error(ErrorCode::Denied)
    );
    median(1_000, || {
        let _ = node.handle(&client, &request);
    })
}

/// The median of a `ConfirmIntro` refused for a proof by another device key on
/// a queue this node is the custodian of: `t_tk + t_cust + t_xv` of the ADR
/// 0021 section 2.14 row, each on its own fresh challenge (issued outside the
/// timing).
fn measure_intro_confirm_refusal() -> Duration {
    let node = IntroNode::new(&[]);
    let (account, device) = (Account::alice(), Device::new(1));
    node.make_custodian(&account, &device);
    let queue = intro_queue_key(&account.id(), 1);
    let names = IntroBlobNames::new(vec![IntroBlobName::new([0x4e; 32])]).unwrap();
    let other_device = Device::new(2);
    median_of(
        (0..CONTACT_RUNS)
            .map(|_| {
                let reader = PeerId::random();
                let nonce = node.intro.issue_read_challenge(&queue, &reader).unwrap();
                let statement =
                    intro_confirm_signed_bytes(&node.peer.to_bytes(), &queue, &nonce, &names)
                        .unwrap();
                let request = ConfirmIntro {
                    account_id: account.id(),
                    device_id: 1,
                    names: names.clone(),
                    auth_proof: other_device.sign(&statement),
                    challenge_nonce: nonce,
                };
                let start = Instant::now();
                let outcome = node.intro.confirm_intro(&request, &reader).unwrap();
                let elapsed = start.elapsed();
                assert_eq!(outcome, ConfirmOutcome::Denied);
                elapsed
            })
            .collect(),
    )
}

#[test]
#[ignore = "prints timings; run on demand, in release mode"]
fn the_cost_of_an_intro_confirm_refusal_is_reported() {
    println!(
        "ConfirmIntro refused for another device key (t_tk + t_cust + t_xv), median of {CONTACT_RUNS} runs, release build: {:?}",
        measure_intro_confirm_refusal()
    );
}

#[test]
fn each_measured_contact_operation_runs_with_the_outcome_it_names() {
    // The asserts inside the measurements are the test.
    let _ = measure_contact_put(4_096);
    let costs = measure_contact_costs_under_register_saturation(SMOKE_CONTACT_RUNS);
    for runs in [
        costs.put_idle_runs,
        costs.get_idle_runs,
        costs.put_saturated_runs,
        costs.get_saturated_runs,
    ] {
        assert_eq!(runs, SMOKE_CONTACT_RUNS);
    }
    assert!(costs.inserts_committed > 0);
    assert!(costs.replaces_committed > 0);
    let _ = measure_reserve_refusal();
    let _ = measure_intro_confirm_refusal();
}

#[test]
#[ignore = "prints timings; run on demand, in release mode"]
fn the_cost_of_a_contact_put_and_get_is_reported_idle_and_under_register_saturation() {
    println!(
        "accepted contact Put commit on the SQLite store, median of {CONTACT_RUNS} runs, release build"
    );
    println!(
        "4 KiB blob                               {:?}",
        measure_contact_put(4_096)
    );
    println!(
        "256 KiB blob                             {:?}",
        measure_contact_put(LARGEST_BLOB_BYTES)
    );
    let costs = measure_contact_costs_under_register_saturation(CONTACT_RUNS);
    println!(
        "{REGISTER_SLOTS} Register slots committing accepted writes, one insert and {} replaces per fresh mailbox",
        COMMITS_PER_OWNER - 1
    );
    println!(
        "Put 4 KiB, store idle                    {:?}",
        costs.put_idle
    );
    println!(
        "Put 4 KiB, Register saturated            {:?}",
        costs.put_saturated
    );
    println!(
        "Get store read, store idle               {:?}",
        costs.get_idle
    );
    println!(
        "Get store read, Register saturated       {:?}",
        costs.get_saturated
    );
    println!(
        "inserts committed while measuring        {}",
        costs.inserts_committed
    );
    println!(
        "replaces committed while measuring       {}",
        costs.replaces_committed
    );
}

#[test]
#[ignore = "prints timings; run on demand, in release mode"]
fn the_cost_of_a_reserve_intro_refusal_is_reported_for_the_key_custody_row() {
    println!(
        "ReserveIntro refused for a device the node does not serve (t_cust), median of 1000, release: {:?}",
        measure_reserve_refusal()
    );
}

/// The blob count of a full mailbox: the default of `--max-blobs-per-mailbox`.
const FULL_MAILBOX_BLOBS: u32 = 10_000;

/// The two queries a `Put` runs on one mailbox: the blob count that exists
/// today and the byte sum of the per-mailbox byte cap (ADR 0021 section 2.14).
const COUNT_QUERY: &str = "SELECT COUNT(*) FROM blobs WHERE mailbox_id = ?1";
const SUM_QUERY: &str = "SELECT SUM(len) FROM blobs WHERE mailbox_id = ?1";

/// A database file of the node's own schema holding `blobs` blobs of
/// `blob_bytes` zero bytes in one mailbox, laid out as `put` lays them out
/// (the row, then the blob on overflow pages); returns the file's directory
/// and a fresh connection on it.
fn filled_database(blobs: u32, blob_bytes: usize) -> (tempfile::TempDir, Connection) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mailboxes.db");
    drop(
        SqliteMailboxStore::open(
            &path,
            StoreLimits {
                max_total_bytes: u64::MAX,
                max_blobs_per_mailbox: blobs,
                mailbox_slots: None,
            },
        )
        .unwrap(),
    );
    let blob_bytes = i64::try_from(blob_bytes).unwrap();
    let mut writer = Connection::open(&path).unwrap();
    let transaction = writer.transaction().unwrap();
    {
        let mut insert = transaction
            .prepare(
                "INSERT INTO blobs (mailbox_id, len, blob, digest, proof)
                 VALUES (?1, ?2, zeroblob(?2), randomblob(32), zeroblob(72))",
            )
            .unwrap();
        for _ in 0..blobs {
            insert
                .execute(rusqlite::params![[7_u8; 32].as_slice(), blob_bytes])
                .unwrap();
        }
    }
    transaction.commit().unwrap();
    drop(writer);
    (directory, Connection::open(&path).unwrap())
}

fn query_number(connection: &Connection, query: &str) -> i64 {
    connection
        .query_row(query, [[7_u8; 32].as_slice()], |row| row.get(0))
        .unwrap()
}

#[test]
fn the_byte_sum_and_the_blob_count_of_a_mailbox_agree_with_what_was_stored() {
    let (_directory, connection) = filled_database(5, 1000);
    assert_eq!(query_number(&connection, COUNT_QUERY), 5);
    assert_eq!(query_number(&connection, SUM_QUERY), 5000);
}

#[test]
#[ignore = "prints timings and writes a 2.5 GiB file; run on demand"]
fn the_cost_of_the_byte_sum_of_a_full_mailbox_is_reported_against_the_count() {
    let (_directory, connection) = filled_database(FULL_MAILBOX_BLOBS, LARGEST_BLOB_BYTES);
    for query in [COUNT_QUERY, SUM_QUERY] {
        let mut plan = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
            .unwrap();
        let rows: Vec<String> = plan
            .query_map([[7_u8; 32].as_slice()], |row| row.get(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        println!("{query}  plan: {rows:?}");
    }
    let first_sum = {
        let start = Instant::now();
        let _ = query_number(&connection, SUM_QUERY);
        start.elapsed()
    };
    let t_count = median(50, || {
        let _ = query_number(&connection, COUNT_QUERY);
    });
    let t_sum = median(50, || {
        let _ = query_number(&connection, SUM_QUERY);
    });
    println!(
        "{FULL_MAILBOX_BLOBS} blobs of {LARGEST_BLOB_BYTES} bytes in one mailbox, median of 50 runs, release build"
    );
    println!("COUNT(*) WHERE mailbox_id   {t_count:?}");
    println!("SUM(len) WHERE mailbox_id   {t_sum:?}   (first run {first_sum:?})");
    println!(
        "SUM / COUNT = {:.2}",
        t_sum.as_secs_f64() / t_count.as_secs_f64()
    );
}

/// The count of registered mailboxes that a quota refusal paid under the store
/// mutex before PS-1105 (ADR 0021 section 2.14, `T_count(N)`).
const REGISTRATION_COUNT_QUERY: &str = "SELECT COUNT(*) FROM mailbox_registrations";

/// A database file of the node's own schema holding `rows` registrations with
/// distinct ids and zero bytes in the other columns, inserted by raw SQL (a
/// count reads no column, so no signature is needed), before any store is
/// opened on it; returns its directory and path.
fn database_with_registrations(rows: u64) -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mailboxes.db");
    drop(roomy_store_at(&path));
    let mut writer = Connection::open(&path).unwrap();
    let transaction = writer.transaction().unwrap();
    {
        let mut insert = transaction
            .prepare(
                "INSERT INTO mailbox_registrations
                     (mailbox_id, mailbox_public_key, version, write_public_key, signature)
                 VALUES (?1, zeroblob(33), zeroblob(8), zeroblob(33), zeroblob(64))",
            )
            .unwrap();
        for row in 0..rows {
            let mut id = [0_u8; 32];
            id[..8].copy_from_slice(&row.to_be_bytes());
            insert.execute([id.as_slice()]).unwrap();
        }
    }
    transaction.commit().unwrap();
    drop(writer);
    (directory, path)
}

fn roomy_store_at(path: &std::path::Path) -> SqliteMailboxStore {
    SqliteMailboxStore::open(
        path,
        StoreLimits {
            max_total_bytes: u64::MAX,
            max_blobs_per_mailbox: 10_000,
            mailbox_slots: None,
        },
    )
    .unwrap()
}

#[test]
fn a_quota_refusal_on_a_filled_registry_answers_quota_exceeded() {
    let (_directory, path) = database_with_registrations(8);
    let store = roomy_store_at(&path);
    let admission = AdmissionPolicy::Open {
        max_mailboxes: std::num::NonZeroU64::new(8).unwrap(),
    };
    assert_eq!(
        store.register(&Owner::new().record(1), admission).unwrap(),
        RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)
    );
    assert_eq!(store.mailbox_count().unwrap(), 8);
}

#[test]
#[ignore = "prints timings and fills two databases; run on demand, in release mode"]
fn the_cost_of_the_registered_mailbox_count_and_of_a_quota_refusal_is_reported() {
    const REFUSALS: usize = 50;
    println!(
        "registered-mailbox count and quota refusal, median of {REFUSALS} runs, release build"
    );
    for rows in [1_024_u64, 65_536] {
        let (_directory, path) = database_with_registrations(rows);
        let scan = Connection::open(&path).unwrap();
        let t_count = median(50, || {
            let _: i64 = scan
                .query_row(REGISTRATION_COUNT_QUERY, [], |row| row.get(0))
                .unwrap();
        });
        // The store opens on the filled file, which is its one count; the
        // records are signed before the clock starts.
        let store = roomy_store_at(&path);
        let admission = AdmissionPolicy::Open {
            max_mailboxes: std::num::NonZeroU64::new(rows).unwrap(),
        };
        let records: Vec<_> = (0..REFUSALS).map(|_| Owner::new().record(1)).collect();
        let t_refusal = median_of(
            records
                .iter()
                .map(|record| {
                    let start = Instant::now();
                    let outcome = store.register(record, admission).unwrap();
                    let elapsed = start.elapsed();
                    assert_eq!(
                        outcome,
                        RegisterOutcome::Refused(RegisterRefusal::QuotaExceeded)
                    );
                    elapsed
                })
                .collect(),
        );
        println!("N = {rows:>6}  T_count (COUNT(*) scan, before PS-1105)  {t_count:?}");
        println!("N = {rows:>6}  quota refusal, whole Register (after)    {t_refusal:?}");
    }
}

/// A `ConfirmMailbox` of `blobs` in `mailbox_id`, signed by `key` at the
/// fixture's time.
fn confirm_of(
    key: &MailboxKey,
    mailbox_id: pigeon_proto::mailbox::MailboxId,
    blobs: &[Vec<u8>],
) -> ConfirmMailbox {
    confirm_of_at(key, mailbox_id, blobs, NOW_MS)
}

/// The same, signed at `confirm_ts_ms`.
fn confirm_of_at(
    key: &MailboxKey,
    mailbox_id: pigeon_proto::mailbox::MailboxId,
    blobs: &[Vec<u8>],
    confirm_ts_ms: u64,
) -> ConfirmMailbox {
    let mut digests: Vec<_> = blobs
        .iter()
        .map(|blob| confirm_digest(&BlobDigest::of(blob)))
        .collect();
    digests.sort_unstable();
    let digests = MailboxBlobDigests::new(digests).unwrap();
    let signature = *MailboxConfirmProof::sign(key, confirm_ts_ms, &digests)
        .unwrap()
        .as_bytes();
    ConfirmMailbox {
        mailbox_id,
        confirm_ts_ms,
        digests,
        signature,
    }
}

/// The `ConfirmMailbox` rows of ADR 0021 section 2.14: the decode of the
/// largest confirm (64 digests), its verify, a forged confirm, a replay (no
/// transaction) and an accepted confirm that deletes one 4 KiB blob (one
/// commit), on the `SQLite` store of a node.
#[test]
#[ignore = "prints timings; run on demand"]
fn the_cost_of_a_mailbox_confirm_is_reported() {
    let directory = tempfile::tempdir().unwrap();
    let store = roomy_store(&directory);
    let mailbox_key = MailboxKey::generate_for_tests().unwrap();
    let record =
        MailboxRegistration::sign(&mailbox_key, 1, &fresh_write_key().public_key().unwrap())
            .unwrap();
    store.register(&record, roomy_admission()).unwrap();
    let mailbox_public_key = mailbox_key.public_key().unwrap();
    let mailbox_id = mailbox_public_key.mailbox_id();
    let service = ConfirmService::new(ConfirmParts {
        registry: store.clone(),
        confirms: store.clone(),
        clock: Arc::new(ManualClock::at_unix_secs(NOW_MS / 1000)),
        window: ReplayWindow::default(),
    })
    .unwrap();
    let largest: Vec<Vec<u8>> = (0..MAX_GET_BLOBS)
        .map(|index| vec![u8::try_from(index).unwrap(); 16])
        .collect();
    let largest_confirm = confirm_of(&mailbox_key, mailbox_id, &largest);
    let encoded = Request::ConfirmMailbox(largest_confirm.clone())
        .encode()
        .unwrap();

    let t_dec = median(200, || {
        let _ = Request::decode(&encoded).unwrap();
    });
    let proof = MailboxConfirmProof::from_bytes(&largest_confirm.signature).unwrap();
    let t_verify = median(1000, || {
        proof
            .verify(&mailbox_public_key, NOW_MS, &largest_confirm.digests)
            .unwrap();
    });
    let forged = confirm_of(
        &MailboxKey::generate_for_tests().unwrap(),
        mailbox_id,
        &largest,
    );
    let refused = median(200, || {
        assert_eq!(service.confirm(&forged), Response::Error(ErrorCode::Denied));
    });
    assert_eq!(service.confirm(&largest_confirm), Response::ConfirmMailbox);
    let replay = median(200, || {
        assert_eq!(service.confirm(&largest_confirm), Response::ConfirmMailbox);
    });
    let blobs: Vec<Vec<u8>> = (0..CONTACT_RUNS)
        .map(|index| {
            let mut blob = vec![0x5A; 4096];
            blob[..8].copy_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
            blob
        })
        .collect();
    for blob in &blobs {
        assert_eq!(
            seed_blob(store.as_ref(), &mailbox_id, blob),
            PutOutcome::Stored
        );
    }
    let accepted = median_of(
        blobs
            .iter()
            .map(|blob| {
                let confirm = confirm_of(&mailbox_key, mailbox_id, std::slice::from_ref(blob));
                let start = Instant::now();
                let response = service.confirm(&confirm);
                let elapsed = start.elapsed();
                assert_eq!(response, Response::ConfirmMailbox);
                elapsed
            })
            .collect(),
    );

    // Review SL-REV-PS162 fix 1(c): the replay with the set at its cap of
    // 10 000 rows, both shapes. All digests in the set, and all digests evicted
    // (10 000 newer entries, so the eviction watermark is above the confirm):
    // the same `2n + 1` primary-key reads, no count over the set, no commit.
    let database = directory.path().join("mailboxes.db");
    let held = confirmed_rows(&database);
    fill_confirmed_set(&service, &mailbox_key, mailbox_id, 10_000 - held, NOW_MS, 1);
    assert_eq!(confirmed_rows(&database), 10_000, "the set is at its cap");
    let replay_full_in_set = median(200, || {
        assert_eq!(service.confirm(&largest_confirm), Response::ConfirmMailbox);
    });
    fill_confirmed_set(&service, &mailbox_key, mailbox_id, 10_000, NOW_MS + 1, 2);
    assert_eq!(confirmed_rows(&database), 10_000, "the set is at its cap");
    let replay_full_evicted = median(200, || {
        assert_eq!(service.confirm(&largest_confirm), Response::ConfirmMailbox);
    });
    assert_eq!(
        confirmed_rows(&database),
        10_000,
        "no replay changed the set"
    );

    println!("ConfirmMailbox, 64 digests, median of N runs, release build");
    println!("t_dec(2960)    Request::decode of a ConfirmMailbox     {t_dec:?}");
    println!("t_xv           MailboxConfirmProof::verify             {t_verify:?}");
    println!("ConfirmService::confirm, signature by another key      {refused:?}");
    println!("ConfirmService::confirm, replay (no transaction)       {replay:?}");
    println!("ConfirmService::confirm, accepted, deletes 4 KiB blob  {accepted:?}");
    println!("replay, set at 10 000 rows, all digests in the set     {replay_full_in_set:?}");
    println!("replay, set at 10 000 rows, all digests evicted        {replay_full_evicted:?}");
}

/// A 16-byte blob that is none of the others of this test: `tag` and `index`.
fn set_blob(tag: u64, index: usize) -> Vec<u8> {
    let mut blob = tag.to_be_bytes().to_vec();
    blob.extend_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
    blob
}

/// Confirms `count` digests that no blob of the test has, 64 at a time, signed
/// at `confirm_ts_ms`; `tag` keeps two calls apart.
fn fill_confirmed_set(
    service: &ConfirmService,
    key: &MailboxKey,
    mailbox_id: pigeon_proto::mailbox::MailboxId,
    count: usize,
    confirm_ts_ms: u64,
    tag: u64,
) {
    let blobs: Vec<Vec<u8>> = (0..count).map(|index| set_blob(tag, index)).collect();
    for batch in blobs.chunks(MAX_GET_BLOBS) {
        assert_eq!(
            service.confirm(&confirm_of_at(key, mailbox_id, batch, confirm_ts_ms)),
            Response::ConfirmMailbox
        );
    }
}

/// The rows of the confirmed set in the database at `path`.
fn confirmed_rows(path: &std::path::Path) -> usize {
    let rows: i64 = Connection::open(path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM mailbox_confirmed", [], |row| {
            row.get(0)
        })
        .unwrap();
    usize::try_from(rows).unwrap()
}
