// SPDX-License-Identifier: AGPL-3.0-only
//! What the reads of the observation cost in checks of a device key for canonical form, and that a
//! read that checks none denies all the same (ADR 0027 section 2.4; ADR 0028 section 2.10): the
//! send permit, the sweep of the own rows at an open and the check of the own list.

use std::time::Duration;

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::device_list::observation::notice::{NoticeAnswerState, OwnDeviceNoticeKind},
    session::record::SessionRecordKeyPrefix,
    work_count,
};
use pigeon_platform::monotonic::{MonotonicClock as _, SuspendCountingClock};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use pigeon_store::sessions;

use super::{
    Scene,
    cap::full_baseline,
    device, key_larger_than, new_key,
    planted::{PlantedNotice, PlantedSubject, notices_record},
};
use crate::{
    error::SdkError, linking::test_support::received_write_grant,
    profile::directory::address::sender_address,
};

const OBSERVED_SET_RECORD: &str = "own.observed_set.v1";
const ANCHOR_RECORD: &str = "own.observation_anchor.v1";
const NOTICES_RECORD: &str = "own.device_list_notices.v1";

/// The checks of a key for canonical form that `work` made.
fn key_checks<T>(work: impl FnOnce() -> T) -> (T, u32) {
    work_count::reset();
    let done = work();
    (done, work_count::take().canonical_key_checks)
}

fn cap() -> u32 {
    u32::try_from(MAX_DEVICE_ENTRIES).unwrap()
}

/// A scene whose observed set holds 1 024 keys, the own key and revoked ones, with those.
fn full_scene() -> (Scene, Vec<DeviceAuthPublicKey>) {
    let scene = Scene::new();
    let revoked = full_baseline(&scene);
    (scene, revoked)
}

/// A scene with the baseline of the own key alone.
fn small_scene() -> Scene {
    let scene = Scene::new();
    scene.baseline();
    scene
}

fn record(scene: &Scene, name: &str) -> Vec<u8> {
    scene.profile.database.get(name).unwrap().unwrap().to_vec()
}

/// Sets the high bit of `key` in the stored observed set: the last byte of the key, so the order of
/// the set stays and its one fault is a key that is not canonical.
fn make_observed_key_bad(scene: &Scene, key: &DeviceAuthPublicKey) {
    let mut set = record(scene, OBSERVED_SET_RECORD);
    let key = key.serialize();
    let at = set
        .windows(key.len())
        .position(|window| window == key)
        .expect("the set holds the key");
    set[at + key.len() - 1] |= 0x80;
    scene.damage(OBSERVED_SET_RECORD, &set);
}

/// The name of a session row of `key` of the own account.
fn own_row(scene: &Scene, key: &DeviceAuthPublicKey) -> String {
    format!(
        "session.v1.{}2",
        SessionRecordKeyPrefix::of(&scene.account_id(), key).as_str()
    )
}

/// Plants a session row of `key` of the own account, as a crash would leave it, and returns its
/// name.
fn plant_own_row(scene: &Scene, key: &DeviceAuthPublicKey) -> String {
    let name = own_row(scene, key);
    sessions::plant_row_for_a_test(&scene.profile.database, &name, b"\x02 left over").unwrap();
    name
}

fn holds_row(scene: &Scene, name: &str) -> bool {
    scene.profile.database.get(name).unwrap().is_some()
}

#[test]
fn a_permit_costs_the_same_with_1024_observed_keys() {
    let small = small_scene();
    let (full, _) = full_scene();
    let permit = |scene: &Scene| {
        key_checks(|| scene.profile.refuse_sending_when_removed().map(drop) == Ok(()))
    };
    let rounds = |scene: &Scene| key_checks(|| scene.profile.due_rotation_round_count() == Ok(0));

    // The one check is of the own key, which the signer gives.
    assert_eq!(permit(&small), (true, 1));
    assert_eq!(permit(&full), (true, 1));
    assert_eq!(rounds(&full), rounds(&small));
}

#[test]
fn a_removed_device_gets_no_permit_beside_a_bad_key() {
    let scene = small_scene();
    let other = key_larger_than(&scene.own_key());
    let mut devices = scene.first_devices();
    devices.add(device(2), other).unwrap();
    devices.revoke(&scene.own_key()).unwrap();
    scene.receive(&scene.list(2, &devices)).unwrap();
    make_observed_key_bad(&scene, &other);
    assert!(
        scene
            .profile
            .observed_device_set(&scene.account_id())
            .is_err(),
        "a read that returns the keys refuses the set"
    );

    assert_eq!(
        scene.profile.refuse_sending_when_removed().map(drop),
        Err(SdkError::OwnDeviceRemoved)
    );
    assert_eq!(scene.profile.due_rotation_round_count(), Ok(0));
}

#[test]
fn a_damaged_set_or_anchor_gives_no_permit() {
    let scene = small_scene();
    let (set, anchor) = (
        record(&scene, OBSERVED_SET_RECORD),
        record(&scene, ANCHOR_RECORD),
    );
    let is_closed = |case: &str| {
        assert!(
            matches!(
                scene.profile.refuse_sending_when_removed().map(drop),
                Err(SdkError::OwnRecordInvalid(_))
            ),
            "{case}"
        );
        assert!(
            matches!(
                scene.profile.due_rotation_round_count(),
                Err(SdkError::OwnRecordInvalid(_))
            ),
            "{case}"
        );
    };
    for (name, stored) in [(OBSERVED_SET_RECORD, &set), (ANCHOR_RECORD, &anchor)] {
        scene.damage(name, &stored[..stored.len() - 1]);
        is_closed(&format!("{name}: cut"));
        let mut format = stored.clone();
        format[0] ^= 0xff;
        scene.damage(name, &format);
        is_closed(&format!("{name}: another format"));
        scene.profile.database.delete(name).unwrap();
        is_closed(&format!("{name}: missing"));
        scene.damage(name, stored);
    }

    // The control: the same records, whole, give the permit.
    assert_eq!(
        scene.profile.refuse_sending_when_removed().map(drop),
        Ok(())
    );
}

#[test]
fn the_own_sweep_checks_only_the_hits() {
    let (scene, revoked) = full_scene();
    let (scene, no_row) = key_checks(|| scene.restart());
    let live = plant_own_row(&scene, &new_key());
    let (scene, no_hit) = key_checks(|| scene.restart());
    let hit = plant_own_row(&scene, &revoked[7]);
    let address = sender_address(&scene.account_id(), &revoked[500]);
    scene
        .profile
        .vault
        .store_received_grant(
            &scene.profile.database,
            &address,
            &received_write_grant(b"public"),
        )
        .unwrap();

    let (scene, hits) = key_checks(|| scene.restart());

    assert_eq!(no_hit, no_row, "an own row no list revokes costs no check");
    assert_eq!(
        hits,
        no_row + 2,
        "one check for each revoked key with a row"
    );
    assert!(!holds_row(&scene, &hit), "the row of a revoked key goes");
    assert_eq!(
        pigeon_store::received_grants::held(&scene.profile.database)
            .unwrap()
            .len(),
        0,
        "the grant of a revoked key goes"
    );
    assert!(holds_row(&scene, &live), "the row of another key stays");
}

/// Fills the notices record with an answered notice for each of `keys`.
fn plant_notices(scene: &Scene, keys: &[DeviceAuthPublicKey]) {
    let planted: Vec<PlantedNotice> = keys
        .iter()
        .zip(1..)
        .map(|(key, change)| PlantedNotice {
            change,
            kind: OwnDeviceNoticeKind::SiblingRemoved,
            answer: NoticeAnswerState::Mine,
            subject: PlantedSubject::Key {
                device_id: 2,
                key: key.serialize(),
            },
        })
        .collect();
    scene.damage(NOTICES_RECORD, &notices_record(&planted));
}

/// What a node serves for the own account reaches the learning exit; the result and the key checks
/// of the exit alone.
fn serve(scene: &Scene, bytes: &[u8]) -> (Result<(), SdkError>, u32) {
    let (account, keys) = (scene.account_id(), scene.keys());
    key_checks(|| {
        scene
            .profile
            .observe_served_own_list(&account, &keys, bytes)
    })
}

/// The answer of the verification of the list `bytes`, and the key checks of that alone.
fn verify(scene: &Scene, bytes: &[u8]) -> (Result<(), RecordError>, u32) {
    let keys = scene.keys();
    key_checks(|| VerifiedOwnList::verify(bytes.to_vec(), &keys).map(drop))
}

/// The bytes of the kept list, which a node that is up to date serves.
fn kept_list(scene: &Scene) -> Vec<u8> {
    scene
        .profile
        .published_records_crypto(&scene.account_id())
        .unwrap()
        .unwrap()
        .device_list_bytes()
        .to_vec()
}

/// A list of 1 024 entries with a changed byte in its last signature, so every other check passes
/// first: the dearest list that does not verify.
fn forged_list(scene: &Scene) -> Vec<u8> {
    let revoked: Vec<DeviceAuthPublicKey> = (1..MAX_DEVICE_ENTRIES).map(|_| new_key()).collect();
    let mut forged = scene.list(9, &super::cap::crowded(scene, &revoked));
    // The post-quantum signature is 4 627 bytes and at most two numbers follow it.
    let inside = forged.len() - 100;
    forged[inside] ^= 0x01;
    forged
}

#[test]
fn an_own_list_that_changes_nothing_reads_the_observation_once_and_no_notice() {
    let small = small_scene();
    let (of_one_key, small_checks) = serve(&small, &kept_list(&small));
    assert_eq!(of_one_key, Ok(()));
    let (scene, revoked) = full_scene();
    let served = kept_list(&scene);
    plant_notices(&scene, &revoked);
    let before = Scene::every_record(&scene.profile);

    let (result, checks) = serve(&scene, &served);

    assert_eq!(result, Ok(()));
    // Each further device key costs three checks: in the served list, in the kept list it is
    // compared with and in the observed set. The notices name each of them and cost none.
    assert_eq!(checks - small_checks, 3 * (cap() - 1));
    assert!(Scene::every_record(&scene.profile) == before, "no write");
}

#[test]
fn a_forged_own_list_costs_its_own_check_and_reads_nothing_stored() {
    let (scene, _) = full_scene();
    let small = small_scene();
    let forged = forged_list(&scene);
    let (verified, verify) = verify(&scene, &forged);
    assert_eq!(verified, Err(RecordError::InvalidSignature));
    assert!(
        verify >= cap(),
        "the keys are checked before the signatures"
    );

    for scene in [&scene, &small] {
        let (result, checks) = serve(scene, &forged);
        assert_eq!(result, Ok(()));
        assert_eq!(checks, verify);
        assert_eq!(scene.pending(), []);
    }
}

#[test]
fn a_served_own_list_that_verifies_is_refused_beside_a_damaged_set() {
    let scene = small_scene();
    let mut devices = scene.first_devices();
    devices.add(device(2), new_key()).unwrap();
    let served = scene.list(2, &devices);
    scene.damage(OBSERVED_SET_RECORD, b"not a set");

    assert!(matches!(
        serve(&scene, &served).0,
        Err(SdkError::OwnRecordInvalid(_))
    ));
}

/// A learning exit verifies the list before it observes it. The list is verified with no held list,
/// so nothing is joined and dropped: at the cap it raises what the received path raises.
#[test]
fn a_served_own_list_at_the_cap_teaches_what_a_received_one_teaches() {
    const RECORDS: [&str; 3] = [OBSERVED_SET_RECORD, ANCHOR_RECORD, NOTICES_RECORD];
    let (scene, revoked) = full_scene();
    let mut next = super::cap::crowded(&scene, &revoked[..MAX_DEVICE_ENTRIES - 2]);
    next.add(device(3), new_key()).unwrap();
    let list = scene.list(2, &next);
    let before = [OBSERVED_SET_RECORD, ANCHOR_RECORD].map(|name| (name, record(&scene, name)));
    scene.receive(&list).unwrap();
    assert_eq!(scene.kinds(), [OwnDeviceNoticeKind::ObservationFull]);
    let received = RECORDS.map(|name| record(&scene, name));
    for (name, value) in &before {
        scene.damage(name, value);
    }
    scene.profile.database.delete(NOTICES_RECORD).unwrap();

    serve(&scene, &list).0.unwrap();

    assert_eq!(RECORDS.map(|name| record(&scene, name)), received);
}

/// The networks a profile joins at most, each of which is asked for the own list.
const NETWORKS: usize = 64;

/// The median of five times of `work`.
fn median_of_five(mut work: impl FnMut()) -> Duration {
    let clock = SuspendCountingClock::process();
    let mut times: [Duration; 5] = std::array::from_fn(|_| {
        let started = clock.now();
        work();
        clock.now().saturating_sub(started)
    });
    times.sort();
    times[2]
}

/// The cost of the check of the own list on the owner thread, with 1 024 keys in the observed set
/// and in the kept list and the notices record full. Printed, never asserted; the profile file is
/// in memory when `TMPDIR` is on a tmpfs.
#[test]
#[ignore = "measurement of the check of the own list, run by hand in the release profile"]
fn measure_the_check_of_the_own_list() {
    let (scene, revoked) = full_scene();
    // 3 198 notices of one key each, the most beside the one aggregate.
    let full: Vec<DeviceAuthPublicKey> = revoked.iter().copied().cycle().take(3_198).collect();
    plant_notices(&scene, &full);
    let (served, forged) = (kept_list(&scene), forged_list(&scene));
    let (account, keys) = (scene.account_id(), scene.keys());
    let ask = |bytes: &[u8], networks: usize| {
        median_of_five(|| {
            for _ in 0..networks {
                scene
                    .profile
                    .observe_served_own_list(&account, &keys, bytes)
                    .unwrap();
            }
        })
    };
    println!(
        "own list check: the kept list served by one network {:?} ({} key checks), by {NETWORKS} \
         networks {:?}; a forged list of {MAX_DEVICE_ENTRIES} entries {:?} ({} key checks), from \
         {NETWORKS} networks {:?}; a list verified alone {:?}; a send permit {:?}",
        ask(&served, 1),
        serve(&scene, &served).1,
        ask(&served, NETWORKS),
        ask(&forged, 1),
        serve(&scene, &forged).1,
        ask(&forged, NETWORKS),
        median_of_five(|| assert!(VerifiedOwnList::verify(served.clone(), &keys).is_ok())),
        median_of_five(|| drop(scene.profile.refuse_sending_when_removed().unwrap())),
    );
}
