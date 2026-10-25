// SPDX-License-Identifier: AGPL-3.0-only
//! The intro storage rules of ADR 0021 sections 2.7 and 2.11: the per-queue
//! cap, the per-prefix share and its release, the linking reserve, the
//! 30-day expiry, the purge, the restart, and that no source prefix reaches
//! the disk.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod intro_common;

use std::{fs, time::Duration};

use intro_common::{BUCKET, GOOD_PROOF, Harness, KIB, MIB, queue_key, requester, settings};
use libp2p::PeerId;
use pigeon_crypto::{mailbox_write_key::MailboxWriteKey, mailbox_write_proof::MailboxWriteProof};
use pigeon_node::{
    connection_gate::SourcePrefix,
    intro::{IntroBlobId, IntroStore, PutOutcome, QueueKind, ReadOutcome, Requester},
    store::{
        MailboxStore as _, MemoryMailboxStore, ProvenBlob, PutOutcome as MailboxPut, StoreLimits,
    },
};
use pigeon_proto::mailbox::MailboxId;

/// Budget 64 MiB, reserve 4 MiB: caps of 1 MiB; wide limiter rates.
fn harness() -> Harness {
    Harness::new(settings(64 * MIB, 4 * MIB))
}

/// Four 256 KiB blobs, the whole share of a prefix, into queues 1 to 4.
fn fill_share(harness: &Harness, who: &Requester) {
    for device in 1..=4 {
        assert_eq!(harness.write(who, 1, device, 256 * KIB), PutOutcome::Stored);
    }
}

fn custodian_of_many(harness: &Harness) {
    for device in 1..=10 {
        harness.custodian(1, device);
    }
}

fn read_ids(harness: &Harness, device: u8) -> Vec<IntroBlobId> {
    let reader = PeerId::random();
    let request = harness.read_request(&reader, 1, device, GOOD_PROOF);
    let ReadOutcome::Blobs(blobs) = harness.service.read(&request, &reader).unwrap() else {
        panic!("read denied");
    };
    blobs.iter().map(|blob| blob.id).collect()
}

#[test]
fn a_prefix_over_its_share_through_many_queues_is_refused() {
    let harness = harness();
    custodian_of_many(&harness);
    let who = requester(1);
    fill_share(&harness, &who);
    assert_eq!(harness.write(&who, 1, 5, BUCKET), PutOutcome::QuotaExceeded);
    // Another prefix is not affected.
    assert_eq!(
        harness.write(&requester(2), 1, 5, BUCKET),
        PutOutcome::Stored
    );
}

#[test]
fn a_confirm_releases_the_share_and_a_write_is_accepted_again() {
    let harness = harness();
    custodian_of_many(&harness);
    let who = requester(1);
    fill_share(&harness, &who);
    let ids = read_ids(&harness, 1);
    assert_eq!(harness.service.confirm(&[1; 32], 1, &ids).unwrap(), 1);
    assert_eq!(harness.service.prefix_bytes(who.prefix), 768 * KIB as u64);
    assert_eq!(harness.write(&who, 1, 5, BUCKET), PutOutcome::Stored);
}

#[test]
fn the_expiry_releases_the_share_and_a_write_is_accepted_again() {
    let harness = harness();
    custodian_of_many(&harness);
    let who = requester(1);
    fill_share(&harness, &who);
    harness.clock.advance(Duration::from_secs(30 * 86_400 + 1));
    assert_eq!(harness.service.expire().unwrap(), 4);
    assert_eq!(harness.service.prefix_bytes(who.prefix), 0);
    assert_eq!(harness.write(&who, 1, 5, BUCKET), PutOutcome::Stored);
}

#[test]
fn a_blob_is_still_there_just_before_the_30_days_and_gone_just_after() {
    let harness = harness();
    harness.custodian(1, 1);
    assert_eq!(
        harness.write(&requester(1), 1, 1, BUCKET),
        PutOutcome::Stored
    );
    harness.clock.advance(Duration::from_secs(30 * 86_400 - 1));
    assert_eq!(read_ids(&harness, 1).len(), 1);
    harness.clock.advance(Duration::from_secs(2));
    assert_eq!(read_ids(&harness, 1).len(), 0);
}

#[test]
fn a_read_without_a_confirm_keeps_the_share_and_a_write_over_it_is_refused() {
    let harness = harness();
    custodian_of_many(&harness);
    let who = requester(1);
    fill_share(&harness, &who);
    for device in 1..=4 {
        assert_eq!(read_ids(&harness, device).len(), 1);
    }
    // Read twice: nothing was deleted and nothing released.
    assert_eq!(read_ids(&harness, 1).len(), 1);
    assert_eq!(harness.service.prefix_bytes(who.prefix), MIB as u64);
    assert_eq!(harness.write(&who, 1, 5, BUCKET), PutOutcome::QuotaExceeded);
}

#[test]
fn the_share_counts_across_the_linking_reserve_and_the_stranger_slice() {
    let harness = harness();
    custodian_of_many(&harness);
    harness.custodian(2, 1);
    let who = requester(1);
    harness
        .service
        .open_linking_queue(&[3; 32], 1, harness.custodian(3, 1));
    assert_eq!(harness.write(&who, 1, 1, 512 * KIB / 2), PutOutcome::Stored);
    assert_eq!(harness.write(&who, 3, 1, 256 * KIB), PutOutcome::Stored);
    assert_eq!(harness.write(&who, 1, 2, 512 * KIB / 2), PutOutcome::Stored);
    assert_eq!(harness.write(&who, 1, 3, 256 * KIB), PutOutcome::Stored);
    assert_eq!(harness.service.prefix_bytes(who.prefix), MIB as u64);
    assert_eq!(harness.write(&who, 3, 1, BUCKET), PutOutcome::QuotaExceeded);
    assert_eq!(harness.write(&who, 1, 4, BUCKET), PutOutcome::QuotaExceeded);
}

#[test]
fn the_reserve_is_refused_to_strangers_and_the_rest_to_linking_queues() {
    // The smallest budget: 16 MiB, reserve 1 MiB, caps of 256 KiB, strangers'
    // slice 15 MiB = 60 prefixes of one largest blob each.
    let harness = Harness::new(settings(16 * MIB, MIB));
    for device in 1..=60 {
        harness.custodian(1, device);
    }
    for n in 0..60_u32 {
        let device = u8::try_from(n + 1).unwrap();
        assert_eq!(
            harness.write(&requester(n), 1, device, 256 * KIB),
            PutOutcome::Stored
        );
    }
    harness.custodian(2, 1);
    assert_eq!(
        harness.write(&requester(100), 2, 1, BUCKET),
        PutOutcome::QuotaExceeded
    );
    // Linking queues draw on the reserve: four prefixes fill 1 MiB.
    let linking_key = harness.custodian(5, 1);
    harness.service.open_linking_queue(&[5; 32], 1, linking_key);
    for n in 200..204 {
        assert_eq!(
            harness.write(&requester(n), 5, 1, 256 * KIB / 4),
            PutOutcome::Stored
        );
    }
    assert_eq!(
        harness.service.slice_bytes(QueueKind::Linking),
        4 * 64 * KIB as u64
    );
}

#[test]
fn the_linking_reserve_fills_after_four_prefixes_and_then_refuses() {
    let harness = Harness::new(settings(16 * MIB, MIB));
    for device in 1..=5 {
        let key = harness.custodian(7, device);
        harness.service.open_linking_queue(&[7; 32], device, key);
    }
    for (n, device) in (0..4_u32).zip(1..=4_u8) {
        assert_eq!(
            harness.write(&requester(n), 7, device, 256 * KIB),
            PutOutcome::Stored
        );
    }
    assert_eq!(
        harness.write(&requester(9), 7, 5, BUCKET),
        PutOutcome::QuotaExceeded
    );
    // The strangers' slice is untouched: a normal queue still takes a blob.
    harness.custodian(8, 1);
    harness.service.close_linking_queue(&[7; 32], 5).unwrap();
    assert_eq!(
        harness.write(&requester(9), 8, 1, BUCKET),
        PutOutcome::Stored
    );
}

#[test]
fn a_linking_queue_is_read_with_the_key_it_is_bound_to_and_not_the_join() {
    let harness = Harness::new(settings(16 * MIB, MIB));
    let temporary_key = harness.custodian(6, 1);
    // The join knows no such device: only the binding opens the queue.
    harness.directory.remove(6, 1);
    harness
        .service
        .open_linking_queue(&[6; 32], 1, temporary_key);
    assert_eq!(
        harness.write(&requester(1), 6, 1, BUCKET),
        PutOutcome::Stored
    );
    let reader = PeerId::random();
    let request = harness.read_request(&reader, 6, 1, GOOD_PROOF);
    let ReadOutcome::Blobs(blobs) = harness.service.read(&request, &reader).unwrap() else {
        panic!("read denied");
    };
    assert_eq!(blobs.len(), 1);
    assert_eq!(harness.verifier.asked(), vec![temporary_key]);
}

#[test]
fn closing_a_linking_queue_deletes_its_blobs_and_frees_the_reserve() {
    let harness = Harness::new(settings(16 * MIB, MIB));
    let key = harness.custodian(6, 1);
    harness.service.open_linking_queue(&[6; 32], 1, key);
    assert_eq!(
        harness.write(&requester(1), 6, 1, 256 * KIB),
        PutOutcome::Stored
    );
    assert_eq!(harness.service.close_linking_queue(&[6; 32], 1).unwrap(), 1);
    assert_eq!(harness.service.slice_bytes(QueueKind::Linking), 0);
    assert_eq!(harness.service.prefix_bytes(requester(1).prefix), 0);
}

#[test]
fn a_key_change_purges_the_queue_and_releases_the_shares() {
    let harness = harness();
    custodian_of_many(&harness);
    let who = requester(1);
    fill_share(&harness, &who);
    assert_eq!(harness.service.purge_device(&[1; 32], 1).unwrap(), 1);
    assert_eq!(read_ids(&harness, 1).len(), 0);
    assert_eq!(harness.service.prefix_bytes(who.prefix), 768 * KIB as u64);
}

#[test]
fn a_full_intro_budget_leaves_a_contact_put_unaffected() {
    let harness = Harness::new(settings(16 * MIB, MIB));
    for device in 1..=60 {
        harness.custodian(1, device);
    }
    for n in 0..60_u32 {
        let device = u8::try_from(n + 1).unwrap();
        assert_eq!(
            harness.write(&requester(n), 1, device, 256 * KIB),
            PutOutcome::Stored
        );
    }
    harness.custodian(2, 1);
    assert_eq!(
        harness.write(&requester(99), 2, 1, BUCKET),
        PutOutcome::QuotaExceeded
    );
    // The mailbox store has a quota of its own.
    let mailboxes = MemoryMailboxStore::new(StoreLimits {
        max_total_bytes: 1 << 20,
        max_blobs_per_mailbox: 10,
    });
    let (mailbox, blob) = (MailboxId::new([1; 32]), [0_u8; 1000]);
    let clock = pigeon_platform::clock::ManualClock::at_unix_secs(1_800_000_000);
    let key = MailboxWriteKey::generate(None, &clock).unwrap();
    let proof = MailboxWriteProof::sign(&key, &mailbox, 1_800_000_000_000, &blob).unwrap();
    assert_eq!(
        mailboxes
            .put(&mailbox, &ProvenBlob::new(&blob, proof))
            .unwrap(),
        MailboxPut::Stored
    );
}

#[test]
fn a_restart_keeps_the_budget_and_queue_caps_and_starts_the_shares_at_zero() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    {
        let harness = Harness::with_store(
            settings(64 * MIB, 4 * MIB),
            IntroStore::open(&path).unwrap(),
        );
        custodian_of_many(&harness);
        // Queue 1 at its 1 MiB cap, from 64 prefixes; prefix 0 also holds 256 KiB
        // in queue 2.
        for prefix in 0..64 {
            assert_eq!(
                harness.write(&requester(prefix), 1, 1, BUCKET),
                PutOutcome::Stored
            );
        }
        assert_eq!(
            harness.write(&requester(0), 1, 2, 256 * KIB),
            PutOutcome::Stored
        );
    }
    let harness = Harness::with_store(
        settings(64 * MIB, 4 * MIB),
        IntroStore::open(&path).unwrap(),
    );
    custodian_of_many(&harness);
    // The slice total and the queue caps are restored from the blobs...
    assert_eq!(
        harness.service.slice_bytes(QueueKind::Stranger),
        (MIB + 256 * KIB) as u64
    );
    assert_eq!(
        harness.write(&requester(100), 1, 1, BUCKET),
        PutOutcome::QuotaExceeded
    );
    // ...and the share of the old prefix starts at zero: it may fill queues
    // again up to its share although it held 272 KiB before.
    let old = requester(0);
    assert_eq!(harness.service.prefix_bytes(old.prefix), 0);
    for device in 3..=6 {
        assert_eq!(
            harness.write(&old, 1, device, 256 * KIB),
            PutOutcome::Stored
        );
    }
}

#[test]
fn a_restart_drops_the_linking_rows_but_keeps_the_stranger_rows() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    {
        let harness =
            Harness::with_store(settings(16 * MIB, MIB), IntroStore::open(&path).unwrap());
        harness.custodian(1, 1);
        assert_eq!(
            harness.write(&requester(1), 1, 1, BUCKET),
            PutOutcome::Stored
        );
        let linking_key = harness.custodian(5, 1);
        harness.service.open_linking_queue(&[5; 32], 1, linking_key);
        assert_eq!(
            harness.write(&requester(2), 5, 1, BUCKET),
            PutOutcome::Stored
        );
        assert_eq!(
            harness.service.slice_bytes(QueueKind::Linking),
            BUCKET as u64
        );
        // The binding is memory-only: it does not outlive this block, same as a
        // restart (SL-PS499 review, finding 1).
    }
    let harness = Harness::with_store(settings(16 * MIB, MIB), IntroStore::open(&path).unwrap());
    assert_eq!(harness.service.slice_bytes(QueueKind::Linking), 0);
    assert_eq!(
        harness.service.slice_bytes(QueueKind::Stranger),
        BUCKET as u64
    );
    // Not merely unrestored in the ledger: the row itself is gone from disk, so
    // the reserve is not held for the blob's 30-day expiry. A second, read-only
    // connection to the same file proves the store holds exactly the stranger
    // row and nothing of the linking queue.
    let raw = IntroStore::open(&path).unwrap();
    let remaining = raw.usage().unwrap();
    assert_eq!(
        remaining.len(),
        1,
        "the linking row must be deleted, not kept orphaned"
    );
    assert_eq!(remaining[0].queue, queue_key(1, 1));
}

#[test]
fn no_source_prefix_is_in_any_file_of_the_data_directory_after_intro_writes() {
    let directory = tempfile::tempdir().unwrap();
    let harness = Harness::with_store(
        settings(64 * MIB, 4 * MIB),
        IntroStore::open(&directory.path().join("intro.db")).unwrap(),
    );
    custodian_of_many(&harness);
    let v6 = 0x0123_4567_89ab_cdef_f0e1_d2c3_b4a5_9687_u128;
    let v4 = 0xC0A8_7B2D_u32; // 192.168.123.45
    for (device, prefix) in [(1_u8, SourcePrefix::V6(v6)), (2, SourcePrefix::V4(v4))] {
        let who = Requester {
            prefix,
            peer: PeerId::random(),
        };
        assert_eq!(harness.write(&who, 1, device, BUCKET), PutOutcome::Stored);
    }
    let needles: Vec<Vec<u8>> = vec![
        v6.to_be_bytes().to_vec(),
        v6.to_le_bytes().to_vec(),
        v4.to_be_bytes().to_vec(),
        v4.to_le_bytes().to_vec(),
        b"192.168.123.45".to_vec(),
        format!("{v4}").into_bytes(),
        format!("{v6:x}").into_bytes(),
    ];
    // Positive control (security-lead review, finding 4): a value known to be
    // on disk, so that the scan below is proven to actually read the file
    // bytes and not pass vacuously. The queue key of device 2 was just written.
    let known_on_disk = queue_key(1, 2).as_bytes().to_vec();
    let mut files = 0;
    let mut found_known_value = false;
    for entry in fs::read_dir(directory.path()).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap();
        files += 1;
        for needle in &needles {
            assert!(
                !bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_slice()),
                "a source prefix is on disk"
            );
        }
        if bytes
            .windows(known_on_disk.len())
            .any(|window| window == known_on_disk.as_slice())
        {
            found_known_value = true;
        }
    }
    assert!(files >= 1, "the scan saw the database");
    assert!(
        found_known_value,
        "the scan did not find a value known to be on disk; the scan itself is broken"
    );
}
