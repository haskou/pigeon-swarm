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
    sync::Arc,
    time::{Duration, Instant},
};

use common::mailbox_owner::{Owner, fresh_write_key};
use pigeon_crypto::mailbox_write_proof::{BlobDigest, MailboxWriteProof};
use pigeon_node::{
    mailbox_v1::{
        WriteParts, WriteService,
        replay::{NoConfirms, ReplayWindow},
    },
    registration::AdmissionPolicy,
    registry::{MailboxRegistry as _, MemoryMailboxRegistry},
    store::{MemoryMailboxStore, SqliteMailboxStore, StoreLimits},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::mailbox_v1::{
    Put, Request,
    limits::{MAX_BLOB_BYTES, MAX_REQUEST_BYTES},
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
        confirms: Arc::new(NoConfirms),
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
