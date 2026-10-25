// SPDX-License-Identifier: AGPL-3.0-only
//! The registry lookup of a `Put` (PS-559, ADR 0021 section 2.5): the `sqlite`
//! registry reads the registration of the mailbox id and decodes the stored
//! record when there is one. A hit then costs a little more than a miss; the
//! difference must stay below 10% of one signature check, or a prober could
//! tell a registered mailbox from an unknown one by the response time (the
//! signature check itself is already equal on both, `constant_work.rs`).
//!
//! The cases are interleaved, the medians printed (run with `--nocapture`), and
//! the registry is filled with other mailboxes first so the lookup walks a real
//! index. Caveat: the median of 201 runs on a shared machine resolves a few
//! microseconds, not nanoseconds; the bound is 10% of about 200 us. A `Put`
//! also takes the registry lock and a connection, which a hit and a miss share.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{
    hint::black_box,
    num::NonZeroU64,
    time::{Duration, Instant},
};

use common::mailbox_owner::{Owner, fresh_write_key};
use pigeon_crypto::mailbox_write_proof::{BlobDigest, MailboxWriteProof};
use pigeon_node::{
    registration::AdmissionPolicy,
    registry::MailboxRegistry,
    store::{SqliteMailboxStore, StoreLimits},
};

/// Runs of each case. The median of this many is stable on a busy machine.
const RUNS: usize = 401;
/// Other registrations in the table, so the lookup walks an index of real depth.
const OTHER_MAILBOXES: usize = 300;
/// The most a hit may cost over a miss, as a share of one signature check.
const MAXIMUM_DIFFERENCE_PERCENT: u128 = 10;

fn median_of(timing: &mut [Duration]) -> Duration {
    timing.sort();
    timing[timing.len() / 2]
}

#[test]
fn a_registry_hit_costs_a_miss_within_a_tenth_of_a_signature_check() {
    let directory = tempfile::tempdir().unwrap();
    let store = SqliteMailboxStore::open(
        &directory.path().join("mailboxes.db"),
        StoreLimits {
            max_total_bytes: 1 << 30,
            max_blobs_per_mailbox: 10,
        },
    )
    .unwrap();
    let admission = AdmissionPolicy::Open {
        max_mailboxes: NonZeroU64::new(10_000).unwrap(),
    };
    for _ in 0..OTHER_MAILBOXES {
        store.register(&Owner::new().record(1), admission).unwrap();
    }
    let held = Owner::new();
    store.register(&held.record(1), admission).unwrap();
    let held_id = held.id();
    let unknown_id = Owner::new().id();
    assert!(store.registration(&held_id).unwrap().is_some());
    assert!(store.registration(&unknown_id).unwrap().is_none());

    // One signature check: the bad proof of a `Put` for a tiny blob.
    let blob = [0_u8; 64];
    let write_key = fresh_write_key();
    let write_public_key = write_key.public_key().unwrap();
    let digest = BlobDigest::of(&blob);
    let proof =
        MailboxWriteProof::sign(&fresh_write_key(), &held_id, 1_800_000_000_000, &blob).unwrap();

    let (mut signature, mut hit, mut miss) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..RUNS {
        let start = Instant::now();
        black_box(proof.verify(&write_public_key, &held_id, &digest).is_ok());
        signature.push(start.elapsed());
        let start = Instant::now();
        black_box(store.registration(&held_id).unwrap());
        hit.push(start.elapsed());
        let start = Instant::now();
        black_box(store.registration(&unknown_id).unwrap());
        miss.push(start.elapsed());
    }
    let (signature, hit, miss) = (
        median_of(&mut signature),
        median_of(&mut hit),
        median_of(&mut miss),
    );
    println!("one signature check          median {signature:?}");
    println!("registry lookup, hit + decode median {hit:?}");
    println!("registry lookup, miss        median {miss:?}");
    let difference = hit.abs_diff(miss);
    println!("hit - miss                         {difference:?}");
    assert!(
        difference.as_nanos() * 100 <= signature.as_nanos() * MAXIMUM_DIFFERENCE_PERCENT,
        "a hit differs from a miss by {difference:?}, over {MAXIMUM_DIFFERENCE_PERCENT}% of a \
         signature check ({signature:?})"
    );
}
