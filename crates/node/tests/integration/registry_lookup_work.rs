// SPDX-License-Identifier: AGPL-3.0-only
//! The registry lookup of a `Put` (ADR 0021 section 2.5): the `sqlite` registry reads
//! the registration of the mailbox id and decodes the stored record when there is
//! one, and a stand-in record when there is none. A hit and a miss must do the same
//! operations, or a prober could tell a registered mailbox from an unknown one by
//! the response time (the signature check is equal on both, `constant_work.rs`).
//!
//! The property is proved by operation counts from `pigeon_crypto::work_count`, not
//! by time: the hit and the miss have the same pinned counts, so a lookup that skipped
//! the stand-in decode (or did it twice) fails. The registry is filled with other
//! mailboxes first so the lookup walks a real index. The cost of one b-tree walk
//! (0.25 us, ADR 0021 section 2.14) is not asserted: no gate resolves it on a loaded
//! machine. The counts belong to the calling thread; the store is synchronous, so the
//! lookup runs on the test's own thread and every counted operation is seen.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;

use std::num::NonZeroU64;

use common::mailbox_owner::Owner;
use pigeon_crypto::work_count::{self, WorkCounts};
use pigeon_node::{
    registration::{Admission, AdmissionPolicy, prefix_share::PrefixDivisor},
    registry::MailboxRegistry,
    store::{SqliteMailboxStore, StoreLimits},
};

/// Other registrations in the table, so the lookup walks an index of real depth.
const OTHER_MAILBOXES: usize = 300;
/// The work of one registry lookup, hit or miss: the two canonical key checks of
/// the record decode (the mailbox key and the write key; the stand-in record has
/// the same two), the 53 bytes hashed for the mailbox id of the decoded record
/// (53 = 20 prefix `pigeon.mailbox-id.v1` + 33 serialized mailbox key, ADR 0001
/// prefix table), and no signature check (a lookup verifies nothing).
const LOOKUP_WORK: WorkCounts = WorkCounts {
    classical_signature_checks: 0,
    post_quantum_signature_checks: 0,
    canonical_key_checks: 2,
    hashed_bytes: 53,
};

/// Runs `work` and returns its result with the operations it did on this
/// thread. Earlier work (the fixture signs and verifies too) is dropped first.
fn counted<T>(work: impl FnOnce() -> T) -> (T, WorkCounts) {
    work_count::reset();
    let result = work();
    (result, work_count::take())
}

#[test]
fn a_registry_hit_does_the_work_of_a_miss() {
    let directory = tempfile::tempdir().unwrap();
    let store = SqliteMailboxStore::open(
        &directory.path().join("mailboxes.db"),
        StoreLimits {
            max_total_bytes: 1 << 30,
            max_blobs_per_mailbox: 10,
            mailbox_slots: None,
        },
    )
    .unwrap();
    // A divisor of 2 gives the one shared source key room for every fixture mailbox.
    let admission = Admission::under(AdmissionPolicy::Open {
        max_mailboxes: NonZeroU64::new(10_000).unwrap(),
        prefix_divisor: PrefixDivisor::new(2).unwrap(),
    });
    for _ in 0..OTHER_MAILBOXES {
        store.register(&Owner::new().record(1), admission).unwrap();
    }
    let held = Owner::new();
    store.register(&held.record(1), admission).unwrap();
    assert_eq!(
        store.mailbox_count().unwrap(),
        u64::try_from(OTHER_MAILBOXES + 1).unwrap(),
        "every fixture mailbox is registered"
    );
    let held_id = held.id();
    let unknown_id = Owner::new().id();

    let (hit, hit_work) = counted(|| store.registration(&held_id).unwrap());
    let (miss, miss_work) = counted(|| store.registration(&unknown_id).unwrap());

    assert!(hit.is_some(), "the held mailbox is found");
    assert!(miss.is_none(), "the unknown mailbox is not found");
    assert_eq!(hit_work, LOOKUP_WORK, "registry lookup, hit + decode");
    assert_eq!(miss_work, hit_work, "registry lookup, miss");
}
