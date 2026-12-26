// SPDX-License-Identifier: AGPL-3.0-only
//! The gated entries with real records, real keys and real signatures. A full gate here is one held
//! permit and one parked waiter: a real wait, seen through the gate's counts. Work is read from
//! `work_count`, and `signature_gate::calls` records the work done before each call of the gate.

use std::num::NonZeroUsize;
use std::thread;
use std::time::Duration;

use pigeon_proto::directory::{DEVICE_BUNDLE_DOMAIN, DeviceBundle, PrekeyBatch};
use pigeon_proto::handle_entry::{HandleKind, SignedHandleEntry};
use pigeon_proto::identity_records::{IdentityDoc, NetworkId};

use super::device_join::{AcceptOutcome, DeviceListJoin, StaleOutcome};
use super::device_list::{DeviceSet, RemoteDevice};
use super::handle_entry::{
    HandleEntryContext, HandleEntryDraft, HandleEntryRules, PendingHandleEntry, VerifiedHandleEntry,
};
use super::identity_doc::VerifiedIdentityDoc;
use super::profile::{ProfileContent, VerifiedProfile};
use super::{AccountKeys, RecordCodec};
use crate::account::AccountId;
use crate::clock::tests::clock_at_millis;
use crate::device_auth::DeviceAuthKey;
use crate::device_bundle::{VerifiedDeviceBundle, sign_device_bundle};
use crate::error::{DirectoryError, RecordError};
use crate::handle::index_key::{HandleIndexKey, HandleSuffix, IndexKind};
use crate::handle::name::{HandleName, ReservedNames};
use crate::mothers::{
    SignatureHalf, flipped_device_list, flipped_identity_doc, flipped_profile, flipped_signature,
};
use crate::prekey_batch::{
    PrekeyBatchContent, VerifiedPrekeyBatch, generate_one_time_prekeys, sign_prekey_batch,
};
use crate::prekeys::generate_static_prekeys_with_registration_id;
use crate::registration_id::RegistrationId;
use crate::signature_gate::{Gated, Slot, TestGate, calls};
use crate::test_directory::{SEED_V1, SEED_V2, TestAccount, device, public, set_of};
use crate::work_count::{self, WorkCounts};

/// The pause between two looks at the gate, and the number of looks that ends a
/// wait that would never end (5 s, well under the 20 s that a mutant run gives
/// a test run). A count, not a clock read: the crate takes no time from
/// `Instant` (`clippy.toml`).
const POLL: Duration = Duration::from_millis(1);
const HANG_POLLS: u32 = 5_000;
const NODE: &[u8] = b"\x00\x24\x08\x01\x12\x20node-a-peer-id-bytes-for-tests!!";

/// The clock of the handle entry, Unix seconds: when it is signed and checked.
const HANDLE_NOW: u64 = 1_800_000_000;

fn handle_name() -> HandleName {
    HandleName::from_canonical(b"alice").expect("canonical")
}

fn handle_network() -> NetworkId {
    NetworkId::new(b"net".to_vec()).expect("network id")
}

/// `bytes` of a handle entry with one signature half flipped.
fn flipped_handle_entry(bytes: &[u8], half: SignatureHalf) -> Vec<u8> {
    let mut entry = SignedHandleEntry::decode(bytes).expect("decodes");
    entry.signature = flipped_signature(&entry.signature, half);
    entry.encode()
}

fn one() -> NonZeroUsize {
    NonZeroUsize::MIN
}

/// A gate with a free permit and a free place.
fn free_gate() -> TestGate {
    TestGate::for_tests(one(), one())
}

/// Runs `check` on a full gate, then shows the gate was not touched by it.
fn with_full_gate<T>(check: impl FnOnce(&TestGate) -> T) -> T {
    let gate = free_gate();
    let mut holder = gate.slot();
    holder
        .before_signature::<()>()
        .expect("the first request gets the permit");
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut waiter = gate.slot();
            waiter
                .before_signature::<()>()
                .expect("the waiter has a place");
        });
        let mut polls = 0_u32;
        while gate.queued_for_tests() != 1 {
            assert!(polls < HANG_POLLS, "the waiter never queued");
            polls += 1;
            thread::sleep(POLL);
        }
        let answer = check(&gate);
        assert_eq!(gate.permits_out_for_tests(), 1, "a permit moved");
        assert_eq!(gate.queued_for_tests(), 1, "a place moved");
        drop(holder);
        answer
    })
}

/// Forgets the work and gate calls of the fixtures.
fn start_counting() {
    calls::take();
    work_count::reset();
}

/// The signatures counted since [`start_counting`] in all, classical first.
fn signatures_after(calls_seen: &[WorkCounts]) -> (u32, u32) {
    let after = work_count::take();
    calls_seen.iter().fold(
        (
            after.classical_signature_checks,
            after.post_quantum_signature_checks,
        ),
        |sum, call| {
            (
                sum.0 + call.classical_signature_checks,
                sum.1 + call.post_quantum_signature_checks,
            )
        },
    )
}

/// One account, its other device, and every record of it that a node verifies.
struct Fixture {
    alice: TestAccount,
    bob: TestAccount,
    first_device: DeviceAuthKey,
    second_device: DeviceAuthKey,
    identity_doc: Vec<u8>,
    profile: Vec<u8>,
    list: Vec<u8>,
    bundle: DeviceBundle,
    batch: PrekeyBatch,
    handle_entry: Vec<u8>,
    /// The full-handle key of the entry, made once: building it inside a
    /// counted run would add the fixture's own key check.
    handle_key: HandleIndexKey,
}

impl Fixture {
    fn new() -> Self {
        let alice = TestAccount::of(SEED_V1);
        let bob = TestAccount::of(SEED_V2);
        let first_device = DeviceAuthKey::generate_for_tests().expect("random");
        let second_device = DeviceAuthKey::generate_for_tests().expect("random");
        let identity_doc = alice
            .signer()
            .identity_doc(1, Vec::new(), None)
            .expect("signed doc");
        let profile = alice
            .signer()
            .profile(
                1,
                ProfileContent {
                    display_name: "Alice".to_owned(),
                    ..ProfileContent::default()
                },
                None,
            )
            .expect("signed profile");
        let list = alice.device_list(1, &set_of(&[(1, &first_device), (2, &second_device)]));
        let bundle = Self::signed_bundle(&alice, &first_device);
        let batch = Self::signed_batch(&alice, &first_device);
        let handle_entry = alice
            .signer()
            .handle_entry(&HandleEntryDraft {
                kind: HandleKind::Entry,
                index: IndexKind::FullHandle,
                name: &handle_name(),
                network_id: &handle_network(),
                version: 1,
                clock_now: HANDLE_NOW,
                supersedes: None,
            })
            .expect("signed handle entry");
        let handle_key = HandleIndexKey::full_handle(
            &handle_name(),
            &HandleSuffix::of(alice.keys().account_id()),
        );
        Self {
            alice,
            bob,
            first_device,
            second_device,
            identity_doc,
            profile,
            list,
            bundle,
            batch,
            handle_entry,
            handle_key,
        }
    }

    fn signed_bundle(alice: &TestAccount, device_key: &DeviceAuthKey) -> DeviceBundle {
        let (bundle, _) = generate_static_prekeys_with_registration_id(
            &alice.identity,
            device(1),
            RegistrationId::generate(),
            &clock_at_millis(1),
        )
        .expect("prekeys");
        sign_device_bundle(device_key, &alice.keys(), 1, &bundle).expect("signed bundle")
    }

    fn signed_batch(alice: &TestAccount, device_key: &DeviceAuthKey) -> PrekeyBatch {
        let (keys, _) = generate_one_time_prekeys(2, &|_| false).expect("generated");
        let account_id = *alice.keys().account_id();
        sign_prekey_batch(
            device_key,
            NODE,
            PrekeyBatchContent {
                account_id: &account_id,
                device_id: device(1),
                sequence: 1,
                one_time_prekeys: keys,
            },
        )
        .expect("signed batch")
    }

    fn account(&self) -> AccountId {
        *self.alice.keys().account_id()
    }

    fn keys(&self) -> AccountKeys {
        self.alice.keys()
    }

    fn both_devices(&self) -> DeviceSet {
        set_of(&[(1, &self.first_device), (2, &self.second_device)])
    }

    fn second_revoked(&self) -> DeviceSet {
        let mut devices = self.both_devices();
        devices
            .revoke(&public(&self.second_device))
            .expect("revoked");
        devices
    }

    fn first_revoked(&self) -> DeviceSet {
        let mut devices = self.both_devices();
        devices
            .revoke(&public(&self.first_device))
            .expect("revoked");
        devices
    }

    /// The join of a list of `version` with `devices`.
    fn join(&self, version: u64, devices: &DeviceSet) -> DeviceListJoin {
        let list = self.alice.device_list(version, devices);
        match DeviceListJoin::accept(&list, &self.keys(), None).expect("verifies") {
            AcceptOutcome::Accepted(join) => join,
            refused => panic!("expected an accepted list, got {refused:?}"),
        }
    }

    /// Steps 1 to 8 of a handle entry of Alice's under its full-handle key: the
    /// checks that come before the gate.
    fn checked_handle_entry(&self, bytes: &[u8]) -> PendingHandleEntry {
        let network_id = handle_network();
        let context = HandleEntryContext {
            network_id: &network_id,
            received_under: &self.handle_key,
            now: HANDLE_NOW,
        };
        let reserved = ReservedNames::new(["admin"]).expect("canonical list");
        PendingHandleEntry::check(bytes, &HandleEntryRules::new(reserved, 300), &context)
            .expect("steps 1 to 8")
    }

    fn active(&self) -> RemoteDevice {
        self.alice.active_device(&self.both_devices(), 1)
    }

    fn bob_active(&self) -> RemoteDevice {
        self.bob
            .active_device(&set_of(&[(1, &self.first_device)]), 1)
    }
}

/// What one gated entry should have done before and after it asked the gate.
struct Order {
    entry: &'static str,
    key_checks_before_the_gate: u32,
    hashed_before_the_gate: bool,
    classical_after_the_gate: u32,
    post_quantum_after_the_gate: u32,
}

/// Runs a gated entry on a free gate that must succeed, and checks the order.
fn assert_order(order: &Order, run: impl FnOnce(&mut Slot<'_>)) {
    let gate = free_gate();
    let mut slot = gate.slot();
    start_counting();
    run(&mut slot);
    let after = work_count::take();
    let calls_seen = calls::take();
    let Order { entry, .. } = order;
    assert_eq!(calls_seen.len(), 1, "{entry}: asks the gate once");
    let before = calls_seen[0];
    assert_eq!(
        (
            before.classical_signature_checks,
            before.post_quantum_signature_checks
        ),
        (0, 0),
        "{entry}: no signature before the gate"
    );
    assert_eq!(
        before.canonical_key_checks, order.key_checks_before_the_gate,
        "{entry}: every key form before the gate"
    );
    assert_eq!(
        before.hashed_bytes > 0,
        order.hashed_before_the_gate,
        "{entry}: the account hash before the gate"
    );
    assert_eq!(
        (
            after.classical_signature_checks,
            after.post_quantum_signature_checks
        ),
        (
            order.classical_after_the_gate,
            order.post_quantum_after_the_gate
        ),
        "{entry}: the signatures after the gate"
    );
    assert_eq!(gate.permits_out_for_tests(), 1, "{entry}: holds its permit");
    drop(slot);
    assert_eq!(gate.permits_out_for_tests(), 0, "{entry}: gives it back");
}

#[test]
fn each_gated_entry_calls_the_gate_once_after_structure_and_before_the_first_signature() {
    let fixture = Fixture::new();
    let account = fixture.account();
    let keys = fixture.keys();
    let active = fixture.active();
    let join = fixture.join(6, &fixture.both_devices());
    let stale_list = fixture.alice.device_list(4, &fixture.second_revoked());
    let dual = |entry, key_checks_before_the_gate, hashed_before_the_gate| Order {
        entry,
        key_checks_before_the_gate,
        hashed_before_the_gate,
        classical_after_the_gate: 1,
        post_quantum_after_the_gate: 1,
    };

    assert_order(&dual("identity doc", 1, true), |slot| {
        VerifiedIdentityDoc::verify_gated(&fixture.identity_doc, &account, None, None, slot)
            .expect("verifies");
    });
    assert_order(&dual("profile", 0, false), |slot| {
        VerifiedProfile::verify_gated(&fixture.profile, &keys, None, slot).expect("verifies");
    });
    assert_order(&dual("accept", 2, false), |slot| {
        let outcome =
            DeviceListJoin::accept_gated(&fixture.list, &keys, None, slot).expect("verifies");
        assert!(matches!(outcome, AcceptOutcome::Accepted(_)));
    });
    assert_order(&dual("learn", 2, false), |slot| {
        DeviceListJoin::learn_from_stale_gated(&stale_list, &keys, &join, slot).expect("learned");
    });
    assert_order(&dual("handle entry", 1, true), |slot| {
        fixture
            .checked_handle_entry(&fixture.handle_entry)
            .verify_signatures_gated(slot)
            .expect("verifies");
    });
    assert_order(
        &Order {
            entry: "bundle",
            key_checks_before_the_gate: 3,
            hashed_before_the_gate: false,
            classical_after_the_gate: 3,
            post_quantum_after_the_gate: 0,
        },
        |slot| {
            VerifiedDeviceBundle::verify_gated(&fixture.bundle, &keys, &active, slot)
                .expect("verifies");
        },
    );
    assert_order(
        &Order {
            entry: "batch",
            key_checks_before_the_gate: 0,
            hashed_before_the_gate: false,
            classical_after_the_gate: 1,
            post_quantum_after_the_gate: 0,
        },
        |slot| {
            VerifiedPrekeyBatch::verify_signature_gated(&fixture.batch, NODE, &active, slot)
                .expect("verifies");
        },
    );
}

#[test]
fn a_second_entry_on_one_slot_reuses_its_permit() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let gate = free_gate();
    let mut slot = gate.slot();
    VerifiedProfile::verify_gated(&fixture.profile, &keys, None, &mut slot).expect("verifies");
    let outcome =
        DeviceListJoin::accept_gated(&fixture.list, &keys, None, &mut slot).expect("verifies");
    assert!(matches!(outcome, AcceptOutcome::Accepted(_)));
    assert_eq!(gate.permits_out_for_tests(), 1);
    assert_eq!(gate.queued_for_tests(), 0);
}

/// The answer was the entry's own refusal, the gate was not asked and no
/// signature ran. The caller's `with_full_gate` shows the gate did not move.
fn assert_refused_without_the_gate<T, E: Copy>(
    case: &str,
    answer: &Result<T, Gated<E>>,
    refusal: impl FnOnce(E) -> bool,
) {
    let seen = calls::take();
    assert_eq!(seen.len(), 0, "{case}: the gate was asked");
    assert_eq!(signatures_after(&seen), (0, 0), "{case}: a signature ran");
    match answer {
        Err(Gated::Refused(error)) => assert!(refusal(*error), "{case}: another refusal"),
        Err(Gated::Busy) => panic!("{case}: answered busy"),
        Ok(_) => panic!("{case}: accepted"),
    }
}

/// `bytes` of a record whose fields `change` touched, its signature unchanged.
fn with_changed_fields<F: RecordCodec>(bytes: &[u8], change: impl FnOnce(&mut F)) -> Vec<u8> {
    let mut signed = F::decode(bytes).expect("decodes");
    change(&mut signed.fields);
    F::encode(&signed).expect("encodes")
}

#[test]
fn a_structural_refusal_never_calls_the_gate_for_an_identity_doc() {
    let fixture = Fixture::new();
    let account = fixture.account();
    let bad_key = with_changed_fields::<IdentityDoc>(&fixture.identity_doc, |fields| {
        fields.identity_public_key[0] ^= 0xFF;
    });
    with_full_gate(|gate| {
        let run = |bytes: &[u8], account: &AccountId, known: Option<u64>| {
            start_counting();
            VerifiedIdentityDoc::verify_gated(bytes, account, None, known, &mut gate.slot())
        };
        assert_refused_without_the_gate("undecodable", &run(b"no", &account, None), |error| {
            matches!(error, RecordError::Encoding(_))
        });
        assert_refused_without_the_gate("bad key", &run(&bad_key, &account, None), |error| {
            error == RecordError::InvalidKey
        });
        let other = *fixture.bob.keys().account_id();
        let answer = run(&fixture.identity_doc, &other, None);
        assert_refused_without_the_gate("wrong account", &answer, |error| {
            error == RecordError::WrongAccount
        });
        let answer = run(&fixture.identity_doc, &account, Some(1));
        assert_refused_without_the_gate("stale", &answer, |error| {
            matches!(error, RecordError::NotNewer { .. })
        });
        let another_key = fixture.bob.keys();
        start_counting();
        let answer = VerifiedIdentityDoc::verify_gated(
            &fixture.identity_doc,
            &account,
            Some(another_key.identity_pq_public_key()),
            None,
            &mut gate.slot(),
        );
        assert_refused_without_the_gate("another pinned key", &answer, |error| {
            error == RecordError::PinnedKeyChanged
        });
    });
}

#[test]
fn a_structural_refusal_never_calls_the_gate_for_a_profile() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    with_full_gate(|gate| {
        let run = |bytes: &[u8], keys: &AccountKeys, known: Option<u64>| {
            start_counting();
            VerifiedProfile::verify_gated(bytes, keys, known, &mut gate.slot())
        };
        assert_refused_without_the_gate("undecodable", &run(b"no", &keys, None), |error| {
            matches!(error, RecordError::Encoding(_))
        });
        let answer = run(&fixture.profile, &fixture.bob.keys(), None);
        assert_refused_without_the_gate("wrong account", &answer, |error| {
            error == RecordError::WrongAccount
        });
        let answer = run(&fixture.profile, &keys, Some(1));
        assert_refused_without_the_gate("stale", &answer, |error| {
            matches!(error, RecordError::NotNewer { .. })
        });
    });
}

#[test]
fn a_structural_refusal_never_calls_the_gate_for_a_device_list() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let current = fixture.join(3, &fixture.both_devices());
    let at_the_floor = fixture.alice.device_list(3, &fixture.both_devices());
    with_full_gate(|gate| {
        let run = |bytes: &[u8], keys: &AccountKeys, current: Option<&DeviceListJoin>| {
            start_counting();
            DeviceListJoin::accept_gated(bytes, keys, current, &mut gate.slot())
        };
        assert_refused_without_the_gate("undecodable", &run(b"no", &keys, None), |error| {
            matches!(error, RecordError::Encoding(_))
        });
        let answer = run(&fixture.list, &fixture.bob.keys(), None);
        assert_refused_without_the_gate("wrong account", &answer, |error| {
            error == RecordError::WrongAccount
        });
        let answer = run(&fixture.list, &fixture.bob.keys(), Some(&current));
        assert_refused_without_the_gate("another account's join", &answer, |error| {
            error == RecordError::WrongAccount
        });
        let answer = run(&at_the_floor, &keys, Some(&current));
        assert_refused_without_the_gate("not above the floor", &answer, |error| {
            matches!(error, RecordError::NotNewer { .. })
        });
    });
}

#[test]
fn a_structural_refusal_never_calls_the_gate_for_a_stale_list() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let current = fixture.join(3, &fixture.both_devices());
    with_full_gate(|gate| {
        let run = |bytes: &[u8], keys: &AccountKeys| {
            start_counting();
            DeviceListJoin::learn_from_stale_gated(bytes, keys, &current, &mut gate.slot())
        };
        assert_refused_without_the_gate("undecodable", &run(b"no", &keys), |error| {
            matches!(error, RecordError::Encoding(_))
        });
        assert_refused_without_the_gate(
            "another account's join",
            &run(&fixture.list, &fixture.bob.keys()),
            |error| error == RecordError::WrongAccount,
        );
    });
}

#[test]
fn a_structural_refusal_never_calls_the_gate_for_a_stale_list_without_a_new_tombstone() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let current = fixture.join(3, &fixture.both_devices());
    let without_a_tombstone = fixture.alice.device_list(2, &fixture.both_devices());
    let above_the_floor = fixture.alice.device_list(4, &fixture.both_devices());
    with_full_gate(|gate| {
        let run = |bytes: &[u8]| {
            start_counting();
            let answer =
                DeviceListJoin::learn_from_stale_gated(bytes, &keys, &current, &mut gate.slot());
            let seen = calls::take();
            assert_eq!(seen.len(), 0, "the gate was asked");
            assert_eq!(signatures_after(&seen), (0, 0), "a signature ran");
            answer
        };
        assert_eq!(run(&without_a_tombstone), Ok(StaleOutcome::NothingNew));
        assert_eq!(run(&above_the_floor), Ok(StaleOutcome::NotStale));
    });
}

#[test]
fn a_structural_refusal_never_calls_the_gate_for_a_bundle() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let active = fixture.active();
    let mut unstructured = fixture.bundle.clone();
    unstructured.device_id = 0;
    let mut bad_key = fixture.bundle.clone();
    bad_key.signed_prekey.public_key[0] ^= 0xFF;
    let other_key = DeviceAuthKey::generate_for_tests().expect("random");
    let other_devices = set_of(&[(1, &other_key)]);
    let new_holder = fixture.alice.active_device(&other_devices, 1);
    with_full_gate(|gate| {
        let run = |bundle: &DeviceBundle, keys: &AccountKeys, device: &RemoteDevice| {
            start_counting();
            VerifiedDeviceBundle::verify_gated(bundle, keys, device, &mut gate.slot())
        };
        let answer = run(&unstructured, &keys, &active);
        assert_refused_without_the_gate("structure", &answer, |error| {
            matches!(error, DirectoryError::Encoding(_))
        });
        assert_refused_without_the_gate("bad key", &run(&bad_key, &keys, &active), |error| {
            error == DirectoryError::InvalidKey
        });
        let answer = run(&fixture.bundle, &fixture.bob.keys(), &active);
        assert_refused_without_the_gate("wrong account", &answer, |error| {
            error == DirectoryError::WrongAccount
        });
        let answer = run(&fixture.bundle, &keys, &new_holder);
        assert_refused_without_the_gate("not the active key", &answer, |error| {
            error == DirectoryError::DeviceNotActive
        });
    });
}

#[test]
fn a_structural_refusal_never_calls_the_gate_for_a_prekey_batch() {
    let fixture = Fixture::new();
    let active = fixture.active();
    let mut another_device = fixture.batch.clone();
    another_device.device_id = 2;
    with_full_gate(|gate| {
        let run = |batch: &PrekeyBatch, node: &[u8], device: &RemoteDevice| {
            start_counting();
            VerifiedPrekeyBatch::verify_signature_gated(batch, node, device, &mut gate.slot())
        };
        assert_refused_without_the_gate("no node", &run(&fixture.batch, b"", &active), |error| {
            matches!(error, DirectoryError::Encoding(_))
        });
        let answer = run(&fixture.batch, NODE, &fixture.bob_active());
        assert_refused_without_the_gate("wrong account", &answer, |error| {
            error == DirectoryError::WrongAccount
        });
        let answer = run(&another_device, NODE, &active);
        assert_refused_without_the_gate("another device", &answer, |error| {
            error == DirectoryError::DeviceNotActive
        });
    });
}

/// The answer was busy, the gate was asked once and no signature ran.
fn assert_busy_without_a_signature<T, E>(case: &str, answer: &Result<T, Gated<E>>) {
    let seen = calls::take();
    assert_eq!(seen.len(), 1, "{case}: asks the gate once");
    assert_eq!(signatures_after(&seen), (0, 0), "{case}: a signature ran");
    assert!(matches!(answer, Err(Gated::Busy)), "{case}: not busy");
}

#[test]
fn a_gate_refusal_runs_no_signature() {
    let fixture = Fixture::new();
    let account = fixture.account();
    let keys = fixture.keys();
    let active = fixture.active();
    let current = fixture.join(3, &fixture.first_revoked());
    let revives_and_revokes = fixture.alice.device_list(4, &fixture.second_revoked());
    let stale_with_a_tombstone = fixture.alice.device_list(2, &fixture.second_revoked());
    let above_the_floor = fixture.alice.device_list(4, &fixture.first_revoked());
    with_full_gate(|gate| {
        start_counting();
        let answer = VerifiedIdentityDoc::verify_gated(
            &fixture.identity_doc,
            &account,
            None,
            None,
            &mut gate.slot(),
        );
        assert_busy_without_a_signature("identity doc", &answer);
        start_counting();
        let answer = VerifiedProfile::verify_gated(&fixture.profile, &keys, None, &mut gate.slot());
        assert_busy_without_a_signature("profile", &answer);
        for (case, list) in [
            ("list above the floor", &above_the_floor),
            ("list that turns out a conflict", &revives_and_revokes),
        ] {
            start_counting();
            let answer =
                DeviceListJoin::accept_gated(list, &keys, Some(&current), &mut gate.slot());
            assert_busy_without_a_signature(case, &answer);
        }
        start_counting();
        let answer = DeviceListJoin::learn_from_stale_gated(
            &stale_with_a_tombstone,
            &keys,
            &current,
            &mut gate.slot(),
        );
        assert_busy_without_a_signature("stale list with a new tombstone", &answer);
        start_counting();
        let answer =
            VerifiedDeviceBundle::verify_gated(&fixture.bundle, &keys, &active, &mut gate.slot());
        assert_busy_without_a_signature("bundle", &answer);
        start_counting();
        let answer = VerifiedPrekeyBatch::verify_signature_gated(
            &fixture.batch,
            NODE,
            &active,
            &mut gate.slot(),
        );
        assert_busy_without_a_signature("batch", &answer);
        start_counting();
        let answer = fixture
            .checked_handle_entry(&fixture.handle_entry)
            .verify_signatures_gated(&mut gate.slot());
        assert_busy_without_a_signature("handle entry", &answer);
    });
}

#[test]
fn a_forged_classical_signature_holds_its_permit_and_spends_no_ml_dsa() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let forged = flipped_profile(&fixture.profile, SignatureHalf::Classical);
    let gate = free_gate();
    let mut slot = gate.slot();
    start_counting();
    assert_eq!(
        VerifiedProfile::verify_gated(&forged, &keys, None, &mut slot),
        Err(Gated::Refused(RecordError::InvalidSignature))
    );
    assert_eq!(signatures_after(&calls::take()), (1, 0));
    assert_eq!(gate.permits_out_for_tests(), 1);
}

/// A gated answer on a free gate is the ungated answer.
fn assert_same_answer<T, E>(
    case: &str,
    ungated: Result<T, E>,
    gated: impl FnOnce(&mut Slot<'_>) -> Result<T, Gated<E>>,
) where
    T: PartialEq + std::fmt::Debug,
    E: PartialEq + std::fmt::Debug,
{
    let gate = free_gate();
    let answer = gated(&mut gate.slot());
    match (ungated, answer) {
        (Ok(plain), Ok(with_gate)) => assert_eq!(plain, with_gate, "{case}"),
        (Err(plain), Err(Gated::Refused(with_gate))) => assert_eq!(plain, with_gate, "{case}"),
        (plain, with_gate) => panic!("{case}: {plain:?} against {with_gate:?}"),
    }
}

#[test]
fn gated_and_ungated_entries_answer_the_same_for_identity_docs() {
    let fixture = Fixture::new();
    let account = fixture.account();
    let other_account = *fixture.bob.keys().account_id();
    let forged = flipped_identity_doc(&fixture.identity_doc, SignatureHalf::Classical);
    let forged_post_quantum =
        flipped_identity_doc(&fixture.identity_doc, SignatureHalf::PostQuantum);
    let pinned = fixture.bob.keys();
    for (case, bytes, for_account, pinned_pq, known) in [
        ("valid", &fixture.identity_doc, &account, None, None),
        ("forged", &forged, &account, None, None),
        ("forged ml-dsa", &forged_post_quantum, &account, None, None),
        ("stale", &fixture.identity_doc, &account, None, Some(1)),
        (
            "wrong account",
            &fixture.identity_doc,
            &other_account,
            None,
            None,
        ),
        (
            "another pinned key",
            &fixture.identity_doc,
            &account,
            Some(pinned.identity_pq_public_key()),
            None,
        ),
    ] {
        assert_same_answer(
            case,
            VerifiedIdentityDoc::verify(bytes, for_account, pinned_pq, known),
            |slot| VerifiedIdentityDoc::verify_gated(bytes, for_account, pinned_pq, known, slot),
        );
    }
}

#[test]
fn gated_and_ungated_entries_answer_the_same_for_profiles() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let other_keys = fixture.bob.keys();
    let forged = flipped_profile(&fixture.profile, SignatureHalf::Classical);
    let forged_post_quantum = flipped_profile(&fixture.profile, SignatureHalf::PostQuantum);
    for (case, bytes, with_keys, known) in [
        ("valid", &fixture.profile, &keys, None),
        ("forged", &forged, &keys, None),
        ("forged ml-dsa", &forged_post_quantum, &keys, None),
        ("stale", &fixture.profile, &keys, Some(1)),
        ("wrong account", &fixture.profile, &other_keys, None),
    ] {
        assert_same_answer(
            case,
            VerifiedProfile::verify(bytes, with_keys, known),
            |slot| VerifiedProfile::verify_gated(bytes, with_keys, known, slot),
        );
    }
}

#[test]
fn gated_and_ungated_entries_answer_the_same_for_joins() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let current = fixture.join(3, &fixture.first_revoked());
    let newer = fixture.alice.device_list(4, &fixture.first_revoked());
    let conflict = fixture.alice.device_list(5, &fixture.both_devices());
    let conflict_learned = fixture.alice.device_list(6, &fixture.second_revoked());
    let forged = flipped_device_list(&newer, SignatureHalf::Classical);
    let stale = fixture.alice.device_list(3, &fixture.first_revoked());
    for (case, bytes, join) in [
        ("first list", &fixture.list, None),
        ("newer", &newer, Some(&current)),
        ("conflict", &conflict, Some(&current)),
        ("conflict that teaches", &conflict_learned, Some(&current)),
        ("forged", &forged, Some(&current)),
        ("at the floor", &stale, Some(&current)),
    ] {
        assert_same_answer(case, DeviceListJoin::accept(bytes, &keys, join), |slot| {
            DeviceListJoin::accept_gated(bytes, &keys, join, slot)
        });
    }
}

#[test]
fn gated_and_ungated_entries_answer_the_same_for_stale_lists() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let current = fixture.join(3, &fixture.both_devices());
    let teaches = fixture.alice.device_list(2, &fixture.second_revoked());
    let forged = flipped_device_list(&teaches, SignatureHalf::Classical);
    let forged_post_quantum = flipped_device_list(&teaches, SignatureHalf::PostQuantum);
    let nothing_new = fixture.alice.device_list(2, &fixture.both_devices());
    let not_stale = fixture.alice.device_list(4, &fixture.both_devices());
    for (case, bytes) in [
        ("teaches", &teaches),
        ("forged", &forged),
        ("forged ml-dsa", &forged_post_quantum),
        ("nothing new", &nothing_new),
        ("not stale", &not_stale),
    ] {
        assert_same_answer(
            case,
            DeviceListJoin::learn_from_stale(bytes, &keys, &current),
            |slot| DeviceListJoin::learn_from_stale_gated(bytes, &keys, &current, slot),
        );
    }
}

#[test]
fn gated_and_ungated_entries_answer_the_same_for_bundles() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let active = fixture.active();
    let mut forged = fixture.bundle.clone();
    forged.signature[0] ^= 1;
    let mut forged_prekey = fixture.bundle.clone();
    forged_prekey.signed_prekey.signature[0] ^= 1;
    forged_prekey.signature = *fixture
        .first_device
        .sign(DEVICE_BUNDLE_DOMAIN, &forged_prekey.signed_fields())
        .expect("signs")
        .as_bytes();
    let summary = |bundle: VerifiedDeviceBundle| (*bundle.device(), bundle.version());
    for (case, bundle) in [
        ("valid", &fixture.bundle),
        ("forged", &forged),
        ("forged prekey", &forged_prekey),
    ] {
        assert_same_answer(
            case,
            VerifiedDeviceBundle::verify(bundle, &keys, &active).map(summary),
            |slot| VerifiedDeviceBundle::verify_gated(bundle, &keys, &active, slot).map(summary),
        );
    }
}

#[test]
fn gated_and_ungated_entries_answer_the_same_for_prekey_batches() {
    let fixture = Fixture::new();
    let active = fixture.active();
    let mut forged = fixture.batch.clone();
    forged.signature[0] ^= 1;
    for (case, batch, node) in [
        ("valid", &fixture.batch, NODE),
        ("forged", &forged, NODE),
        ("another node", &fixture.batch, b"another node".as_slice()),
    ] {
        assert_same_answer(
            case,
            VerifiedPrekeyBatch::verify_signature(batch, node, &active),
            |slot| VerifiedPrekeyBatch::verify_signature_gated(batch, node, &active, slot),
        );
    }
}

#[test]
fn gated_and_ungated_entries_answer_the_same_for_handle_entries() {
    let fixture = Fixture::new();
    let forged = flipped_handle_entry(&fixture.handle_entry, SignatureHalf::Classical);
    let forged_post_quantum =
        flipped_handle_entry(&fixture.handle_entry, SignatureHalf::PostQuantum);
    let summary = |entry: VerifiedHandleEntry| (*entry.account_id(), entry.version());
    for (case, bytes) in [
        ("valid", &fixture.handle_entry),
        ("forged", &forged),
        ("forged ml-dsa", &forged_post_quantum),
    ] {
        assert_same_answer(
            case,
            fixture
                .checked_handle_entry(bytes)
                .verify_signatures()
                .map(summary),
            |slot| {
                fixture
                    .checked_handle_entry(bytes)
                    .verify_signatures_gated(slot)
                    .map(summary)
            },
        );
    }
}
