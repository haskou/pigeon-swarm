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
//! - `ReadIntro` with a bad proof costs one signature check whichever way the
//!   queue is owned (PS-588, SL-PS584 F2): a queue this node is the custodian of
//!   (a database read plus the join decode), a listed account the node holds no
//!   prekeys for, an unknown account (an empty query), and a linking queue (a map
//!   hit). Each is also held to the lookup bound of PS-559: no case differs from
//!   another by more than a tenth of one signature check. A read costs about
//!   five signature checks, so that bound is a small share of a read: each case
//!   is the lowest of several round medians, which a loaded machine cannot push
//!   apart unevenly (BUG-015).
//!
//! The work is measured in time with the real `pigeon-crypto`: a skipped
//! signature check is far cheaper than a done one, so the median of each
//! refusal must reach half of the reference median. Cases are interleaved, so a
//! slow moment of the machine hits all of them. The numbers are printed (run
//! with `--nocapture`). Planted-bug control: remove the extra check in
//! `verify_with_constant_work` of `registry.rs`, or let the `Put` skip the
//! stand-in verification (tiny blob) or the hash (big blob), and these tests
//! fail.
//!
//! Wall-clock timing needs a quiet machine: `.config/nextest.toml` runs this
//! binary alone (every test slot is taken) and retries a failed attempt twice,
//! because a gap that comes from the code is there in every attempt and noise
//! is not (BUG-016). The bound is not widened.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
mod linking_witness;

use std::{
    hint::black_box,
    num::NonZeroU64,
    sync::Arc,
    time::{Duration, Instant},
};

use common::{
    intro_node::IntroNode,
    mailbox_owner::{Owner, fresh_write_key},
    records::{Account, Device},
};
use libp2p::PeerId;
use linking_witness::Temporary;
use pigeon_crypto::{
    device::DeviceId, device_auth::DeviceAuthKey,
    identity_records::device_join::stand_in::StandInDeviceJoin, intro_read_proof::IntroReadProof,
    mailbox_registration::MailboxRegistration,
};
use pigeon_node::{
    intro::{
        ReadOutcome,
        adapters::{CryptoIntroQueueKeys, CryptoIntroReadVerifier},
        ports::{IntroQueueKeys, IntroReadVerifier},
    },
    mailbox_v1::{
        WriteParts, WriteService,
        replay::{NoConfirms, ReplayWindow},
    },
    registration::{AdmissionPolicy, RegisterDecision, RegistrationService},
    registry::{MailboxRegistry, MemoryMailboxRegistry},
    store::{MemoryMailboxStore, StoreLimits},
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{ErrorCode, ReadIntro, RegistrationRecord, Response},
};

/// Runs of each case. The median of this many is stable on a busy machine.
const RUNS: usize = 201;
/// Rounds of the `ReadIntro` comparison, and runs of each case in a round
/// (`lowest_round_medians`). A read costs about five signature checks, so the
/// 10 % bound is a small share of it and a single median of a loaded machine
/// can miss it by chance (BUG-015).
const ROUNDS: usize = 9;
const ROUND_RUNS: usize = 41;
/// A refusal must cost at least this share of the reference. A skipped
/// signature check leaves close to nothing of the cost, so half is a wide
/// margin against noise.
const MINIMUM_SHARE_PERCENT: u128 = 50;
/// The most one `ReadIntro` case may differ from another, as a share of one
/// signature check: the bound PS-559 set for a registry hit against a miss
/// (`registry_lookup_work.rs`).
const MAXIMUM_DIFFERENCE_PERCENT: u128 = 10;
/// The device whose queue most `ReadIntro` cases read.
const INTRO_DEVICE_ID: u8 = 1;
/// A device the custodian account lists but the node holds no prekeys for.
const LISTED_DEVICE_ID: u8 = 2;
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

/// Median time of each case over `runs` interleaved runs.
fn run_medians(cases: &mut [Case<'_>], runs: usize) -> Vec<Duration> {
    let mut timings: Vec<Vec<Duration>> = vec![Vec::with_capacity(runs); cases.len()];
    for _ in 0..runs {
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
            timing[runs / 2]
        })
        .collect()
}

/// Median time of each case over [`RUNS`] interleaved runs.
fn medians(cases: &mut [Case<'_>]) -> Vec<Duration> {
    run_medians(cases, RUNS)
}

/// The lowest of [`ROUNDS`] medians of each case, each median over
/// [`ROUND_RUNS`] interleaved runs. Other work on the machine only ever adds
/// time, and it adds unevenly to the cases, so a spread of whole-run medians
/// under load says nothing about the code. The lowest round median of a case
/// is the one that load touched least; a real cost difference of the code is in
/// every round and stays in the lowest one, so the bound still tells it.
fn lowest_round_medians(cases: &mut [Case<'_>]) -> Vec<Duration> {
    let mut lowest = run_medians(cases, ROUND_RUNS);
    for _ in 1..ROUNDS {
        for (lowest, round) in lowest.iter_mut().zip(run_medians(cases, ROUND_RUNS)) {
            *lowest = (*lowest).min(round);
        }
    }
    lowest
}

/// Checks that every case after the first (the reference) costs at least
/// [`MINIMUM_SHARE_PERCENT`] of it, and prints the numbers.
fn assert_equal_work(cases: &mut [Case<'_>]) {
    let medians = medians(cases);
    assert_share_of_reference(cases, &medians);
}

/// The check of [`assert_equal_work`] over medians that are already measured.
fn assert_share_of_reference(cases: &[Case<'_>], medians: &[Duration]) {
    let reference = medians[0];
    for (case, median) in cases.iter().zip(medians) {
        println!("{:<40} median {median:?}", case.name);
    }
    for (case, median) in cases.iter().zip(medians).skip(1) {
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

/// A signer of a `ReadIntro` proof: the node it names and the challenge nonce
/// in, the 64 proof bytes out.
type ProofSigner<'a> = Box<dyn Fn(&PeerId, &ChallengeNonce) -> [u8; 64] + 'a>;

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
        let account = temporary.identity.account_id();
        Self {
            account_bytes: temporary.id(),
            device_id: INTRO_DEVICE_ID,
            right_proof: Box::new(move |node, nonce| temporary.read_proof(node, nonce)),
            wrong_proof: Box::new(move |node, nonce| {
                *IntroReadProof::sign(
                    wrong_key,
                    &node.to_bytes(),
                    &account,
                    DeviceId::new(INTRO_DEVICE_ID).unwrap(),
                    nonce,
                )
                .unwrap()
                .as_bytes()
            }),
        }
    }
}

/// `count` read requests for `target`, each on its own fresh challenge for its
/// own peer and each carrying the wrong proof of the target, a key the queue is
/// not bound to. They are made before the timing starts, so the timed work is
/// the `read` call alone (the challenge is redeemed inside it, as in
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
            let nonce = node.intro.issue_read_challenge(&queue, &reader).unwrap();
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

/// A `ReadIntro` case that spends the prepared `reads` one per run and checks
/// each answer is `Denied`.
fn read_case<'a>(
    name: &'static str,
    node: &'a IntroNode,
    reads: Vec<(ReadIntro, PeerId)>,
) -> Case<'a> {
    let mut reads = reads.into_iter();
    Case {
        name,
        work: Box::new(move || {
            let (request, reader) = reads.next().unwrap();
            let outcome = node.intro.read(&request, &reader).unwrap();
            assert_eq!(black_box(outcome), ReadOutcome::Denied);
        }),
    }
}

/// A `ReadIntro` with a bad proof costs one signature check and the same
/// lookup work, whoever owns the queue (SL-PS584 F2, ADR 0021 sections 2.4 and
/// 2.7): the custodian lookup of a hit reads the database and decodes the join,
/// a miss reads nothing, a linking queue is a map hit. The signature check is
/// timed apart as the yardstick of the difference bound.
#[test]
fn a_read_intro_with_a_bad_proof_costs_the_same_for_every_queue_owner() {
    let node = IntroNode::new(&[]);
    let alice = Account::alice();
    // The node is the custodian of device 1 of `alice`; the others are listed (a
    // join and a bundle) but the node holds no prekeys for them.
    // The list has 4 devices on purpose: as many as the stand-in join of the
    // custodian lookup (the decode costs one key check per entry; a list of
    // another size decodes in proportion, about 24.5 us per device in release:
    // the residual of ADR 0021 section 2.14, so the 10% bound holds only near 4
    // entries). Planted bugs: removing the stand-in, its decode or the linking
    // lookup fails this test in debug; removing only the pool row read on a
    // miss fails it in release only (about 1 us, below the debug bound).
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
    // of a real signed bundle (PS-615, ADR 0025 section 2.6.2, A37). Its good
    // proof is the one `TemporaryIdentity::sign_intro_read` signs.
    let temporary = Temporary::new();
    node.intro.open_linking_queue(&temporary.witness);
    let wrong_device = Device::new(INTRO_DEVICE_ID);
    let wrong_key = DeviceAuthKey::generate().unwrap();

    let custodian = ReadTarget::stored(
        alice.id(),
        INTRO_DEVICE_ID,
        &alice,
        &custodian_device,
        &wrong_device,
    );
    let listed = ReadTarget::stored(
        alice.id(),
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

    // One signature check, the yardstick: the adapter on the stand-in-like bad
    // proof of a prepared read, repeated.
    let verifier = CryptoIntroReadVerifier::new(&node.peer);
    let yardstick_key = custodian_device.public_key();
    let (yardstick, _) = bad_proof_reads(&node, &custodian, 1).remove(0);

    let mut cases = [
        read_case(
            "read intro: bad proof, custodian (reference)",
            &node,
            bad_proof_reads(&node, &custodian, ROUNDS * ROUND_RUNS),
        ),
        read_case(
            "read intro: bad proof, listed, not custodian",
            &node,
            bad_proof_reads(&node, &listed, ROUNDS * ROUND_RUNS),
        ),
        read_case(
            "read intro: unknown account",
            &node,
            bad_proof_reads(&node, &unknown, ROUNDS * ROUND_RUNS),
        ),
        read_case(
            "read intro: bad proof, linking queue",
            &node,
            bad_proof_reads(&node, &linking, ROUNDS * ROUND_RUNS),
        ),
        Case {
            name: "one signature check (yardstick)",
            work: Box::new(|| {
                black_box(verifier.verifies(
                    &yardstick_key,
                    &yardstick.account_id,
                    yardstick.device_id,
                    &yardstick.challenge_nonce,
                    &yardstick.auth_proof,
                ));
            }),
        },
    ];
    let medians = lowest_round_medians(&mut cases);
    let (reads, signature) = (&medians[..4], medians[4]);
    assert_share_of_reference(&cases[..4], reads);
    println!("one signature check (yardstick)          median {signature:?}");
    assert_difference_within_bound(reads, signature);
}

/// A read request with the proof of the key the queue is bound to.
fn good_read(node: &IntroNode, target: &ReadTarget<'_>) -> (ReadIntro, PeerId) {
    let queue = CryptoIntroQueueKeys.queue_key(&target.account_bytes, target.device_id);
    let reader = PeerId::random();
    let nonce: ChallengeNonce = node.intro.issue_read_challenge(&queue, &reader).unwrap();
    let auth_proof = (target.right_proof)(&node.peer, &nonce);
    let request = ReadIntro {
        account_id: target.account_bytes,
        device_id: target.device_id,
        auth_proof,
        challenge_nonce: nonce,
    };
    (request, reader)
}

/// Checks that the slowest and the fastest of `medians` differ by at most
/// [`MAXIMUM_DIFFERENCE_PERCENT`] of one `signature` check.
fn assert_difference_within_bound(medians: &[Duration], signature: Duration) {
    let slowest = medians.iter().max().unwrap();
    let fastest = medians.iter().min().unwrap();
    let difference = slowest.abs_diff(*fastest);
    println!("slowest - fastest read                   {difference:?}");
    assert!(
        difference.as_nanos() * 100 <= signature.as_nanos() * MAXIMUM_DIFFERENCE_PERCENT,
        "the cases differ by {difference:?}, over {MAXIMUM_DIFFERENCE_PERCENT}% of a signature \
         check ({signature:?}): the lookup costs tell the owners apart"
    );
}
