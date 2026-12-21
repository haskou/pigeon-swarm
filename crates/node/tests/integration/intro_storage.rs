// SPDX-License-Identifier: AGPL-3.0-only
//! The intro storage rules of ADR 0021 sections 2.7 and 2.11: the per-queue
//! cap, the per-prefix share and its release, the linking reserve, the
//! 30-day expiry, the purge, the restart, and that no source prefix reaches
//! the disk.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::common;
use crate::intro_common;

use std::{
    fs,
    net::{IpAddr, Ipv6Addr},
    num::NonZeroU64,
    time::Duration,
};

use common::{linking::Temporary, mailbox_owner::seed_blob};
use intro_common::{
    BUCKET, GOOD_PROOF, Harness, KIB, MIB, names_of, queue_key, requester, settings,
};
use libp2p::PeerId;
use pigeon_crypto::{mailbox_write_key::MailboxWriteKey, mailbox_write_proof::MailboxWriteProof};
use pigeon_node::{
    connection_gate::{PrefixLengths, SourceKeys, SourcePrefix},
    intro::{
        ConfirmOutcome, IntroBlobId, IntroStore, PutOutcome, QueueKind, ReadOutcome, Requester,
        ReserveOutcome, ports::IntroQueueKeys as _,
    },
    store::{
        MailboxStore as _, MemoryMailboxStore, ProvenBlob, PutOutcome as MailboxPut,
        SqliteMailboxStore, StoreLimits,
    },
};
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{ChallengePurpose, PutIntro, ReadIntro, ReserveIntro, limits::ACCOUNT_ID_BYTES},
};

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

/// Reserve and put in one step for a queue named by its full account id: the
/// temporary accounts of the linking tests have real, derived ids.
fn write_to(
    harness: &Harness,
    who: &Requester,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device: u8,
    size: usize,
) -> PutOutcome {
    let ReserveOutcome::Ticket(ticket) = harness.service.reserve(
        &ReserveIntro {
            account_id: *account_id,
            device_id: device,
        },
        who,
    ) else {
        panic!("ReserveIntro was denied");
    };
    harness
        .service
        .put(
            &PutIntro {
                account_id: *account_id,
                device_id: device,
                ticket,
                blob: vec![0xA5; size],
            },
            who,
        )
        .unwrap()
}

/// A temporary account whose queue is open on the harness's service, through
/// the witness of its real signed bundle.
fn open_temporary(harness: &Harness) -> Temporary {
    let temporary = Temporary::new();
    harness.service.open_linking_queue(&temporary.witness);
    temporary
}

/// The queue key the harness's naming double gives (`account_id`, `device`).
fn queue_key_of(
    account_id: &[u8; ACCOUNT_ID_BYTES],
    device: u8,
) -> pigeon_proto::mailbox_v1::IntroQueueKey {
    intro_common::NamedQueueKeys.queue_key(account_id, device)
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
    let names = names_of(harness.read_names(1, 1));
    assert_eq!(harness.confirm(1, 1, &names), ConfirmOutcome::Confirmed);
    assert_eq!(read_ids(&harness, 1).len(), 0);
    assert_eq!(harness.service.prefix_bytes(who.prefix()), 768 * KIB as u64);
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
    assert_eq!(harness.service.prefix_bytes(who.prefix()), 0);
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
    assert_eq!(harness.service.prefix_bytes(who.prefix()), MIB as u64);
    assert_eq!(harness.write(&who, 1, 5, BUCKET), PutOutcome::QuotaExceeded);
}

#[test]
fn the_share_counts_across_the_linking_reserve_and_the_stranger_slice() {
    let harness = harness();
    custodian_of_many(&harness);
    harness.custodian(2, 1);
    let who = requester(1);
    let linking = open_temporary(&harness);
    assert_eq!(harness.write(&who, 1, 1, 512 * KIB / 2), PutOutcome::Stored);
    assert_eq!(
        write_to(&harness, &who, &linking.id(), 1, 256 * KIB),
        PutOutcome::Stored
    );
    assert_eq!(harness.write(&who, 1, 2, 512 * KIB / 2), PutOutcome::Stored);
    assert_eq!(harness.write(&who, 1, 3, 256 * KIB), PutOutcome::Stored);
    assert_eq!(harness.service.prefix_bytes(who.prefix()), MIB as u64);
    assert_eq!(
        write_to(&harness, &who, &linking.id(), 1, BUCKET),
        PutOutcome::QuotaExceeded
    );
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
    let linking = open_temporary(&harness);
    for n in 200..204 {
        assert_eq!(
            write_to(&harness, &requester(n), &linking.id(), 1, 256 * KIB / 4),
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
    // A linking queue is always device 1 of its own temporary account, so five
    // queues are five accounts.
    let temporaries: Vec<Temporary> = (0..5).map(|_| open_temporary(&harness)).collect();
    for (n, temporary) in (0..4_u32).zip(&temporaries) {
        assert_eq!(
            write_to(&harness, &requester(n), &temporary.id(), 1, 256 * KIB),
            PutOutcome::Stored
        );
    }
    assert_eq!(
        write_to(&harness, &requester(9), &temporaries[4].id(), 1, BUCKET),
        PutOutcome::QuotaExceeded
    );
    // The strangers' slice is untouched: a normal queue still takes a blob.
    harness.custodian(8, 1);
    assert_eq!(
        harness.write(&requester(9), 8, 1, BUCKET),
        PutOutcome::Stored
    );
}

#[test]
fn a_linking_queue_is_read_with_the_key_it_is_bound_to_and_not_the_join() {
    let harness = Harness::new(settings(16 * MIB, MIB));
    // The directory (the join) has no entry for this derived account id: only
    // the binding opens the queue.
    let temporary = open_temporary(&harness);
    harness.verifier.set_signer(temporary.device_key());
    assert_eq!(
        write_to(&harness, &requester(1), &temporary.id(), 1, BUCKET),
        PutOutcome::Stored
    );
    let reader = PeerId::random();
    let nonce = harness
        .book
        .issue(
            ChallengePurpose::IntroRead,
            queue_key_of(&temporary.id(), 1).as_bytes(),
            &crate::common::asker(&reader),
        )
        .unwrap();
    let request = ReadIntro {
        account_id: temporary.id(),
        device_id: 1,
        auth_proof: GOOD_PROOF,
        challenge_nonce: nonce,
    };
    let ReadOutcome::Blobs(blobs) = harness.service.read(&request, &reader).unwrap() else {
        panic!("read denied");
    };
    assert_eq!(blobs.len(), 1);
    assert_eq!(harness.verifier.asked(), vec![temporary.device_key()]);
}

#[test]
fn a_key_change_purges_the_queue_and_releases_the_shares() {
    let harness = harness();
    custodian_of_many(&harness);
    let who = requester(1);
    fill_share(&harness, &who);
    assert_eq!(harness.service.purge_device(&[1; 32], 1).unwrap(), 1);
    assert_eq!(read_ids(&harness, 1).len(), 0);
    assert_eq!(harness.service.prefix_bytes(who.prefix()), 768 * KIB as u64);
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
        mailbox_slots: None,
    });
    let (mailbox, blob) = (MailboxId::new([1; 32]), [0_u8; 1000]);
    let key = MailboxWriteKey::generate_for_tests().unwrap();
    let proof = MailboxWriteProof::sign(&key, &mailbox, 1_800_000_000_000, &blob).unwrap();
    assert_eq!(
        mailboxes
            .put(&mailbox, &ProvenBlob::new(&blob, proof))
            .unwrap(),
        MailboxPut::Stored
    );
}

/// `max_total_bytes` does not cover the intro queues (ADR 0021 section 2.7,
/// "Storage of its own"): their bytes count neither against the node total nor
/// against the byte cap of a mailbox. The mailbox side is the node's own store
/// (the one that enforces the floor); the intro side is the service with its
/// own database and budget. No code connects the two budgets, so this test is
/// the proof that none ever starts to.
#[test]
fn intro_bytes_do_not_count_against_the_mailbox_byte_cap() {
    let harness = Harness::new(settings(16 * MIB, MIB));
    harness.custodian(1, 1);
    assert_eq!(
        harness.write(&requester(1), 1, 1, BUCKET),
        PutOutcome::Stored
    );
    // Two slots over 4 MiB: each mailbox may hold 2 MiB, which is eight blobs
    // of 256 KiB; the intro blob above comes on top of the node total.
    let directory = tempfile::tempdir().unwrap();
    let mib = u64::try_from(MIB).unwrap();
    let mailboxes = SqliteMailboxStore::open(
        &directory.path().join("mailboxes.db"),
        StoreLimits {
            max_total_bytes: 4 * mib,
            max_blobs_per_mailbox: 100,
            mailbox_slots: NonZeroU64::new(2),
        },
    )
    .unwrap();
    assert_eq!(mailboxes.mailbox_byte_cap(), 2 * mib);
    for mailbox in [MailboxId::new([1; 32]), MailboxId::new([2; 32])] {
        for n in 0..8_u8 {
            assert_eq!(
                seed_blob(&mailboxes, &mailbox, &vec![n; 256 * KIB]),
                MailboxPut::Stored
            );
        }
        assert_eq!(
            seed_blob(&mailboxes, &mailbox, &[9; 1]),
            MailboxPut::QuotaExceeded
        );
    }
    // The mailboxes are at the node total; an intro write is still accepted.
    harness.custodian(1, 2);
    assert_eq!(
        harness.write(&requester(2), 1, 2, BUCKET),
        PutOutcome::Stored
    );
}

#[test]
fn a_restart_keeps_the_budget_and_queue_caps_and_scales_the_shares_down() {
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
    // ...and the old prefix holds nothing by name, but its allowance is scaled
    // down by the 1.25 MiB nobody can name: it keeps one largest blob.
    let old = requester(0);
    assert_eq!(harness.service.prefix_bytes(old.prefix()), 0);
    assert_eq!(harness.write(&old, 1, 3, 256 * KIB), PutOutcome::Stored);
    assert_eq!(harness.write(&old, 1, 4, BUCKET), PutOutcome::QuotaExceeded);
    // A stranger that never wrote here is scaled down alike.
    assert_eq!(
        harness.write(&requester(200), 1, 5, 256 * KIB),
        PutOutcome::Stored
    );
    assert_eq!(
        harness.write(&requester(200), 1, 6, BUCKET),
        PutOutcome::QuotaExceeded
    );
}

/// Four prefixes fill queue 1 (device 1) to its 1 MiB cap with one 256 KiB blob
/// each, on a store at `path`; the node then stops.
fn fill_queue_one_and_stop(path: &std::path::Path) {
    let harness = Harness::with_store(settings(64 * MIB, 4 * MIB), IntroStore::open(path).unwrap());
    custodian_of_many(&harness);
    for prefix in 10..14 {
        assert_eq!(
            harness.write(&requester(prefix), 1, 1, 256 * KIB),
            PutOutcome::Stored
        );
    }
}

/// The node started again on the store of [`fill_queue_one_and_stop`]: 1 MiB
/// is held and no writer is known.
fn restarted_node(path: &std::path::Path) -> Harness {
    let harness = Harness::with_store(settings(64 * MIB, 4 * MIB), IntroStore::open(path).unwrap());
    custodian_of_many(&harness);
    harness
}

/// Whether `who` is held to one largest blob: a second write after one 256 KiB
/// blob is refused.
fn is_held_to_one_largest_blob(harness: &Harness, who: &Requester, first_device: u8) -> bool {
    harness.write(who, 1, first_device, 256 * KIB) == PutOutcome::Stored
        && harness.write(who, 1, first_device + 1, BUCKET) == PutOutcome::QuotaExceeded
}

#[test]
fn after_a_restart_a_prefix_is_held_to_one_largest_blob_and_without_one_it_holds_its_share() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    fill_queue_one_and_stop(&path);
    let restarted = restarted_node(&path);
    assert_eq!(restarted.service.prefix_bytes(requester(10).prefix()), 0);
    assert!(is_held_to_one_largest_blob(&restarted, &requester(10), 2));

    // The planted control: the same writes on a node whose store is empty are
    // not refused, so the refusal above is the restored share and nothing else.
    let control = Harness::new(settings(64 * MIB, 4 * MIB));
    custodian_of_many(&control);
    assert!(!is_held_to_one_largest_blob(&control, &requester(10), 2));
}

#[test]
fn a_confirm_of_the_restored_blobs_gives_the_allowance_back() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    fill_queue_one_and_stop(&path);
    let harness = restarted_node(&path);
    let who = requester(10);
    assert!(is_held_to_one_largest_blob(&harness, &who, 2));
    let names = harness.read_names(1, 1);
    assert_eq!(names.len(), 4);
    assert_eq!(
        harness.confirm(1, 1, &names_of(names[..2].to_vec())),
        ConfirmOutcome::Confirmed
    );
    assert_eq!(read_ids(&harness, 1).len(), 2);
    // Half of the restored bytes are gone: the allowance is 512 KiB, and the
    // prefix holds 256 KiB + 16 KiB (the refused write was not stored).
    assert_eq!(harness.write(&who, 1, 4, 256 * KIB), PutOutcome::Stored);
    assert_eq!(harness.write(&who, 1, 5, BUCKET), PutOutcome::QuotaExceeded);
    assert_eq!(
        harness.confirm(1, 1, &names_of(names[2..].to_vec())),
        ConfirmOutcome::Confirmed
    );
    assert_eq!(read_ids(&harness, 1).len(), 0);
    assert_eq!(harness.write(&who, 1, 5, 256 * KIB), PutOutcome::Stored);
}

#[test]
fn the_expiry_of_the_restored_blobs_gives_the_allowance_back() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    fill_queue_one_and_stop(&path);
    let harness = restarted_node(&path);
    let who = requester(10);
    // The restored blobs are 30 days old minus one day when this one is
    // written, so only they expire on the next day.
    harness.clock.advance(Duration::from_hours(29 * 24));
    assert!(is_held_to_one_largest_blob(&harness, &who, 2));
    harness.clock.advance(Duration::from_secs(86_400 + 1));
    assert_eq!(harness.service.expire().unwrap(), 4);
    assert_eq!(harness.write(&who, 1, 4, 256 * KIB), PutOutcome::Stored);
    assert_eq!(harness.write(&who, 1, 5, 256 * KIB), PutOutcome::Stored);
}

#[test]
fn the_purge_of_a_restored_queue_gives_the_allowance_back() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    fill_queue_one_and_stop(&path);
    let harness = restarted_node(&path);
    let who = requester(10);
    assert!(is_held_to_one_largest_blob(&harness, &who, 2));
    assert_eq!(harness.service.purge_device(&[1; 32], 1).unwrap(), 4);
    assert_eq!(harness.write(&who, 1, 4, 256 * KIB), PutOutcome::Stored);
    assert_eq!(harness.write(&who, 1, 5, 256 * KIB), PutOutcome::Stored);
}

#[test]
fn a_linking_write_after_a_restart_uses_the_scaled_allowance() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    fill_queue_one_and_stop(&path);
    let harness = restarted_node(&path);
    let linking = open_temporary(&harness);
    let who = requester(10);
    assert_eq!(
        write_to(&harness, &who, &linking.id(), 1, 256 * KIB),
        PutOutcome::Stored
    );
    assert_eq!(
        write_to(&harness, &who, &linking.id(), 1, BUCKET),
        PutOutcome::QuotaExceeded
    );
}

#[test]
fn a_prefix_holds_at_most_the_cap_plus_256_kib_after_each_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    let share = MIB as u64;
    let mut stored = 0_u64;
    let mut next_device = 1_u8;
    for restarts in 0..=3_u64 {
        // The same attacker prefix each time; the node restarts between runs.
        let harness = Harness::with_store(
            settings(64 * MIB, 4 * MIB),
            IntroStore::open(&path).unwrap(),
        );
        for device in 1..=100 {
            harness.custodian(1, device);
        }
        let attacker = requester(7);
        while harness.write(&attacker, 1, next_device, 256 * KIB) == PutOutcome::Stored {
            stored += 256 * KIB as u64;
            next_device += 1;
        }
        assert_eq!(
            stored,
            share + restarts * 256 * KIB as u64,
            "after {restarts} restarts"
        );
        // The next smaller bucket is refused too: the bound is not a bucket edge.
        assert_eq!(
            harness.write(&attacker, 1, next_device, BUCKET),
            PutOutcome::QuotaExceeded
        );
    }
}

#[test]
fn at_the_default_divisor_one_prefix_fills_one_queue_over_three_real_restarts() {
    // ADR 0021 section 4, residual of the per-queue sub-cap: at the divisor 4
    // each restart gives the same prefix another 256 KiB in the same queue,
    // so after d - 1 = 3 restarts it holds the whole 1 MiB queue and nobody
    // else can write there.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("intro.db");
    let attacker = requester(7);
    for restarts in 0..=3_u64 {
        let harness = restarted_node(&path);
        let restored = restarts * 256 * KIB as u64;
        assert_eq!(harness.service.slice_bytes(QueueKind::Stranger), restored);
        assert_eq!(harness.service.prefix_bytes(attacker.prefix()), 0);
        // One more 256 KiB, then the next write (the smallest bucket) is refused.
        assert_eq!(
            harness.write(&attacker, 1, 1, 256 * KIB),
            PutOutcome::Stored,
            "after {restarts} restarts"
        );
        assert_eq!(
            harness.service.slice_bytes(QueueKind::Stranger),
            restored + 256 * KIB as u64,
            "after {restarts} restarts"
        );
        assert_eq!(
            harness.write(&attacker, 1, 1, BUCKET),
            PutOutcome::QuotaExceeded,
            "after {restarts} restarts"
        );
    }
    // The queue is the prefix's alone: a prefix that never wrote is refused.
    let harness = restarted_node(&path);
    assert_eq!(harness.service.slice_bytes(QueueKind::Stranger), MIB as u64);
    assert_eq!(
        harness.write(&requester(8), 1, 1, BUCKET),
        PutOutcome::QuotaExceeded
    );
}

#[test]
fn one_prefix_cannot_fill_an_intro_queue_but_four_prefixes_do() {
    let harness = harness();
    custodian_of_many(&harness);
    let who = requester(1);
    // 1/4 of the 1 MiB queue: one blob of 256 KiB, then nothing more of it.
    assert_eq!(harness.write(&who, 1, 1, 256 * KIB), PutOutcome::Stored);
    assert_eq!(harness.write(&who, 1, 1, BUCKET), PutOutcome::QuotaExceeded);
    // It still has room in the queue of another device.
    assert_eq!(harness.write(&who, 1, 2, BUCKET), PutOutcome::Stored);
    for prefix in 2..=4 {
        assert_eq!(
            harness.write(&requester(prefix), 1, 1, 256 * KIB),
            PutOutcome::Stored
        );
    }
    assert_eq!(
        harness.write(&requester(5), 1, 1, BUCKET),
        PutOutcome::QuotaExceeded
    );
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
        let linking = open_temporary(&harness);
        assert_eq!(
            write_to(&harness, &requester(2), &linking.id(), 1, BUCKET),
            PutOutcome::Stored
        );
        assert_eq!(
            harness.service.slice_bytes(QueueKind::Linking),
            BUCKET as u64
        );
        // The binding is memory-only: it does not outlive this block, same as a
        // restart.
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
            source: SourceKeys::single_level(prefix),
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
    // Positive control: a value known to be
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

// --- the levels of a native IPv6 source (ADR 0021 section 2.0, "IPv6 levels") ---

/// A requester at the native IPv6 source in the `/56` number `subnet` of the `/48` number `site`
/// of the `/32` number `allocation`, cut as the node cuts it by default.
fn native_requester(allocation: u16, site: u16, subnet: u16) -> Requester {
    let address = Ipv6Addr::new(0x2001, 0x0db8 + allocation, site, subnet << 8, 0, 0, 0, 1);
    Requester {
        source: PrefixLengths::new(32, 56)
            .unwrap()
            .keys_of_ip(IpAddr::V6(address)),
        peer: PeerId::random(),
    }
}

#[test]
fn forty_base_prefixes_of_one_site_store_one_site_share_and_another_site_is_served() {
    let harness = harness();
    for device in 1..=41 {
        harness.custodian(1, device);
    }
    // A /48 holds 1 MiB over all queues: four blobs of 256 KiB of the forty.
    let answers: Vec<_> = (0..40_u16)
        .map(|subnet| {
            harness.write(
                &native_requester(0, 1, subnet),
                1,
                u8::try_from(subnet + 1).unwrap(),
                256 * KIB,
            )
        })
        .collect();
    assert_eq!(
        answers
            .iter()
            .filter(|answer| **answer == PutOutcome::Stored)
            .count(),
        4
    );
    assert_eq!(
        answers
            .iter()
            .filter(|answer| **answer == PutOutcome::QuotaExceeded)
            .count(),
        36
    );
    assert_eq!(
        harness.write(&native_requester(0, 2, 0), 1, 41, 256 * KIB),
        PutOutcome::Stored
    );
}

#[test]
fn the_linking_reserve_fills_after_four_sites_in_two_allocations_and_not_before() {
    // Budget 64 MiB, reserve 4 MiB: a /48 holds 1 MiB and a /32 2 MiB of the reserve. Every blob
    // goes into a temporary queue of its own, from a /56 of its own.
    let harness = harness();
    let queues: Vec<Temporary> = (0..25).map(|_| open_temporary(&harness)).collect();
    let mut next_queue = queues.iter();
    let mut put = |who: &Requester| {
        let temporary = next_queue.next().unwrap();
        write_to(&harness, who, &temporary.id(), 1, 256 * KIB)
    };
    // Four sites of one allocation ask for four blobs each: the /32 stops at 2 MiB, eight blobs.
    let one_allocation: Vec<_> = (0..4)
        .flat_map(|site| (0..4).map(move |subnet| native_requester(0, site, subnet)))
        .collect();
    let answers: Vec<_> = one_allocation.iter().map(&mut put).collect();
    let stored = answers
        .iter()
        .filter(|answer| **answer == PutOutcome::Stored)
        .count();
    assert_eq!(stored, 8);
    assert!(
        answers[8..]
            .iter()
            .all(|answer| *answer == PutOutcome::QuotaExceeded)
    );
    assert_eq!(
        harness.service.slice_bytes(QueueKind::Linking),
        2 * MIB as u64
    );
    // Two sites of a second allocation take the rest of the reserve.
    for subnet in 0..4 {
        assert_eq!(put(&native_requester(1, 0, subnet)), PutOutcome::Stored);
        assert_eq!(put(&native_requester(1, 1, subnet)), PutOutcome::Stored);
    }
    assert_eq!(
        harness.service.slice_bytes(QueueKind::Linking),
        4 * MIB as u64
    );
    assert_eq!(
        put(&native_requester(2, 0, 0)),
        PutOutcome::QuotaExceeded,
        "the reserve is full"
    );
}
