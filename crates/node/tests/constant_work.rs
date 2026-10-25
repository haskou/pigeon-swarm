// SPDX-License-Identifier: AGPL-3.0-only
//! The refusals that must cost what the accepted case costs (PS-554, ADR 0021
//! sections 2.3 and 2.5): a prober that can time a node must not tell from the
//! response time whether the node holds a mailbox.
//!
//! - `Register` refused for the version floor, a tombstone or the held version
//!   with other bytes costs one signature check, like a record that is accepted
//!   again (the reference: the held record sent a second time, which verifies
//!   its signature and changes nothing). Timed at the registry port, where the
//!   rule lives.
//! - `Put` of an unknown mailbox costs the hash and the signature check of a
//!   bad proof for a registered mailbox (the reference). A big blob (the hash
//!   dominates) and a tiny one (the signature check dominates) are timed apart,
//!   so a skipped half cannot hide behind the other.
//!
//! The work is measured in time with the real `pigeon-crypto`: a skipped
//! signature check is far cheaper than a done one, so the median of each
//! refusal must reach half of the reference median. Cases are interleaved, so a
//! slow moment of the machine hits all of them. The numbers are printed (run
//! with `--nocapture`). Planted-bug control: remove the extra check in
//! `verify_with_constant_work` of `registry.rs`, or let the `Put` skip the
//! stand-in verification (tiny blob) or the hash (big blob), and these tests
//! fail.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{
    hint::black_box,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};

use common::mailbox_owner::{Owner, fresh_write_key};
use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_node::{
    mailbox_v1::{
        WriteParts, WriteService,
        replay::{NoConfirms, ReplayWindow},
    },
    registration::{AdmissionPolicy, RegisterDecision, RegistrationService},
    registry::{MailboxRegistry, MemoryMailboxRegistry},
    store::{MemoryMailboxStore, StoreLimits},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::mailbox_v1::{ErrorCode, RegistrationRecord, Response};

/// Runs of each case. The median of this many is stable on a busy machine.
const RUNS: usize = 201;
/// A refusal must cost at least this share of the reference. A skipped
/// signature check leaves close to nothing of the cost, so half is a wide
/// margin against noise.
const MINIMUM_SHARE_PERCENT: u128 = 50;
/// The node clock of the `Put` fixture, in milliseconds.
const NOW_MS: u64 = 1_800_000_000_000;
/// A blob big enough that its hash is more than half of the cost of a `Put`
/// (the hash of 64 KiB is about twice the signature check).
const BIG_BLOB_BYTES: usize = 65_536;
/// A blob so small that its hash costs next to nothing: the signature check is
/// almost the whole cost of a `Put`.
const TINY_BLOB_BYTES: usize = 64;

/// A named piece of work to time.
struct Case<'a> {
    name: &'static str,
    work: Box<dyn FnMut() + 'a>,
}

/// Median time of each case over [`RUNS`] interleaved rounds.
fn medians(cases: &mut [Case<'_>]) -> Vec<Duration> {
    let mut timings: Vec<Vec<Duration>> = vec![Vec::with_capacity(RUNS); cases.len()];
    for _ in 0..RUNS {
        for (case, timing) in cases.iter_mut().zip(&mut timings) {
            let start = Instant::now();
            (case.work)();
            timing.push(start.elapsed());
        }
    }
    timings
        .into_iter()
        .map(|mut timing| {
            timing.sort();
            timing[RUNS / 2]
        })
        .collect()
}

/// Checks that every case after the first (the reference) costs at least
/// [`MINIMUM_SHARE_PERCENT`] of it, and prints the numbers.
fn assert_equal_work(cases: &mut [Case<'_>]) {
    let medians = medians(cases);
    let reference = medians[0];
    for (case, median) in cases.iter().zip(&medians) {
        println!("{:<40} median {median:?}", case.name);
    }
    for (case, median) in cases.iter().zip(&medians).skip(1) {
        assert!(
            median.as_nanos() * 100 >= reference.as_nanos() * MINIMUM_SHARE_PERCENT,
            "{} costs {median:?}, the reference {:?}: work was skipped",
            case.name,
            cases[0].name,
        );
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

fn registration_service() -> (Arc<MemoryMailboxRegistry>, RegistrationService) {
    let registry = Arc::new(MemoryMailboxRegistry::new());
    let service = RegistrationService::new(
        registry.clone(),
        AdmissionPolicy::Open {
            max_mailboxes: NonZeroU64::new(8).unwrap(),
        },
    );
    (registry, service)
}

#[test]
fn a_refused_register_does_the_signature_work_of_an_accepted_one() {
    let (registry, service) = registration_service();
    let held_owner = Owner::new();
    let held = held_owner.record(2);
    assert_eq!(service.register(&wire(&held)), RegisterDecision::Registered);
    let below_floor = held_owner.record(1);
    let other_bytes = held_owner.record(2);
    assert_ne!(held.signature(), other_bytes.signature());
    let removed_owner = Owner::new();
    let removed = removed_owner.record(3);
    assert_eq!(
        service.register(&wire(&removed)),
        RegisterDecision::Registered
    );
    assert!(registry.remove(&removed.mailbox_id()).unwrap());

    // The answers first: every refusal is `DENIED`, the repeat is accepted.
    assert_eq!(
        service.register(&wire(&held)),
        RegisterDecision::AlreadyRegistered
    );
    for refused in [&below_floor, &other_bytes, &removed] {
        assert_eq!(service.register(&wire(refused)), RegisterDecision::Denied);
    }

    // Timed at the registry, where the rule lives: through the service every
    // request also pays for the canonical check of its keys, which is the same
    // for all of them and would hide a skipped signature check.
    let mut cases = [
        registry_case("register: held record again (reference)", &registry, &held),
        registry_case("register: version below the floor", &registry, &below_floor),
        registry_case(
            "register: same version, other bytes",
            &registry,
            &other_bytes,
        ),
        registry_case("register: tombstone floor", &registry, &removed),
    ];
    assert_equal_work(&mut cases);
}

/// A `Register` of `record` at the registry, under an open admission policy.
fn registry_case<'a>(
    name: &'static str,
    registry: &'a MemoryMailboxRegistry,
    record: &'a MailboxRegistration,
) -> Case<'a> {
    let admission = AdmissionPolicy::Open {
        max_mailboxes: NonZeroU64::new(8).unwrap(),
    };
    Case {
        name,
        work: Box::new(move || {
            black_box(registry.register(record, admission).unwrap());
        }),
    }
}

fn write_service(registry: Arc<MemoryMailboxRegistry>) -> WriteService {
    WriteService::new(WriteParts {
        registry,
        store: Arc::new(MemoryMailboxStore::new(StoreLimits {
            max_total_bytes: 1 << 30,
            max_blobs_per_mailbox: 10,
        })),
        confirms: Arc::new(NoConfirms),
        clock: Arc::new(ManualClock::at_unix_secs(NOW_MS / 1000)),
        window: ReplayWindow::default(),
    })
    .unwrap()
}

fn is_denied(response: &Response) -> bool {
    matches!(response, Response::Error(ErrorCode::Denied))
}

/// The `Put` of an unknown mailbox against a bad proof for a known one, for a
/// blob of `blob_bytes`.
fn assert_unknown_put_costs_a_bad_proof(blob_bytes: usize) {
    let (registry, registration) = registration_service();
    let known = Owner::new();
    assert_eq!(
        registration.register(&wire(&known.record(1))),
        RegisterDecision::Registered
    );
    let service = write_service(registry);
    let blob = vec![0xA5; blob_bytes];
    // Signed by a key that is not the registered one: a hash and a failing
    // verification, the reference.
    let bad_proof = known.put_signed_by(&fresh_write_key(), &blob, NOW_MS);
    let unknown = Owner::new().put(&blob, NOW_MS);

    assert!(is_denied(&service.put(false, &bad_proof)));
    assert!(is_denied(&service.put(false, &unknown)));

    let mut cases = [
        Case {
            name: "put: bad proof, known mailbox (reference)",
            work: Box::new(|| {
                black_box(service.put(false, &bad_proof));
            }),
        },
        Case {
            name: "put: unknown mailbox",
            work: Box::new(|| {
                black_box(service.put(false, &unknown));
            }),
        },
    ];
    assert_equal_work(&mut cases);
}

/// The hash dominates the reference (about 60 % of it), so a `Put` that
/// skipped the hash but kept the signature check falls below the bound.
#[test]
fn a_put_of_an_unknown_mailbox_does_the_hash_work_of_a_bad_proof() {
    assert_unknown_put_costs_a_bad_proof(BIG_BLOB_BYTES);
}

/// The hash is negligible, the signature check dominates, so a `Put` that
/// hashed but skipped the signature check falls below the bound, which the big
/// blob cannot show (the hash alone is above half of its reference).
#[test]
fn a_put_of_an_unknown_mailbox_does_the_signature_work_of_a_bad_proof() {
    assert_unknown_put_costs_a_bad_proof(TINY_BLOB_BYTES);
}
