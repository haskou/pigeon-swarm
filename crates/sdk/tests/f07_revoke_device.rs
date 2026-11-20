// SPDX-License-Identifier: AGPL-3.0-only
//! Flow F07 (docs/flows.yaml; spec sections 4.5.7 and 7.3): an account revokes
//! one of its own devices, and the write key that the revoked device holds is
//! `DENIED` once the remaining devices have rotated.
//!
//! These are the acceptance tests of PS-809, written first by the T card
//! PS-1384 from the spec and from the state-table rows of spec section 3.2.1
//! that the note "CARD MAP PS-1368" maps to PS-809. Each test states one
//! behaviour and names its rows:
//!
//! | test | criterion 3 of PS-809 | rows |
//! | --- | --- | --- |
//! | `the_rotation_runs_only_when_the_clock_passes_the_deadline_the_product_drew` | timing, probed one second either side | W3, W5 |
//! | `a_put_with_the_revoked_devices_write_key_is_denied_once_a_node_holds_version_plus_one` | (a) | G12 |
//! | `the_contact_holds_the_rotated_grant_of_the_account` | (b) | G13, G10 rule 5 |
//! | `the_contacts_next_put_is_accepted_after_the_rotation` | (b) | G13 |
//! | `the_contact_refuses_a_message_labelled_with_the_revoked_key` | (c) | D19 |
//! | `the_contact_holds_one_contact_device_notice_for_the_revoked_key` | (c) | D19 |
//! | `the_revoked_device_raises_its_own_device_notice` | (d) | D15, D16 |
//! | `the_revoked_device_sends_nothing` | (d) | D16, W11 |
//! | `the_node_purges_the_intro_queue_of_the_revoked_device_when_it_holds_the_list` | (e) | D21 |
//! | `the_node_refuses_the_intro_read_of_the_revoked_device_when_it_holds_the_list` | (e) | D21 |
//! | `the_node_refuses_a_prekey_batch_of_the_revoked_device` | (e) | D21 check 1 (prekey batch); the bundle half is `crates/node/src/records/bundle/purge_tests.rs` |
//! | `the_revoked_device_still_reads_its_own_mailbox` | (f) | D21 |
//! | `each_remaining_sibling_holds_the_rotated_grant_of_the_other` | (g) | W9, G5, G6 |
//! | `the_revoked_device_is_given_no_rotated_grant` | (g) | W9, D15 |
//! | `every_identity_of_the_flow_is_a_v2_identity` | criterion 5 | spec 3.13.7 |
//! | `the_canary_scan_searches_every_secret_in_every_place_and_form` | criterion 5 | spec 7.3 |
//! | `the_canary_scan_finds_every_planted_copy` | criterion 5 (control) | spec 7.3 |
//! | `the_canary_scan_finds_no_byte_of_a_secret` | criterion 5 | spec 7.3 |
//!
//! Every negative result has a positive control built the same way: the old-key
//! `Put` is accepted before the rotation and `DENIED` after it, the intro read
//! is served before the revocation, a late message of the second device is
//! opened before the contact holds the revoking list, the second device sends
//! before it is revoked, and the canary scan finds planted copies.
//!
//! The attacker actions of the flow, all with real crypto and on the real wire:
//!
//! - (a) the test signs a `Put` with the private write key it read out of the
//!   profile of the revoked device (a removed device signs nothing, D16);
//! - (c) a message the second device sealed before its revocation is delivered
//!   to the contact late, after the contact holds the revoking list;
//! - (e) the revoked device reads its intro queue and publishes a prekey batch
//!   at a node that holds the revoking list, before any rotation.
//!
//! The flow itself lives in `f07_revoke_device/scene.rs`: real
//! `pigeon-node` binaries, real seeds, records, signatures, `SQLCipher` profiles
//! and libsignal sessions, as in `f06_link_device.rs`. The scene is the only
//! file PS-809 fills in; this file is never edited by it.
//!
//! Test-only shortcuts the scene may use, and no other (none fakes crypto):
//!
//! - (a) the records of the account are copied from one node to the others,
//!   where the nodes will replicate them (PS-032, as in F06);
//! - (b) the clock of the profile environment is a manual clock that the scene
//!   moves past the deadline the product drew, never a shortened deadline in
//!   product code (PS-1262);
//! - (c) the KDF cost of the test profiles is the test cost where F06 uses it.

#[path = "f07_revoke_device/scene.rs"]
mod scene;
#[path = "support/mod.rs"]
mod support;

use std::{collections::BTreeSet, time::Duration};

use pigeon_crypto::{
    account::{AccountId, IdentityPqKeyHash},
    identity_pq::PQ_PUBLIC_KEY_LEN,
};
use scene::{
    Answer, CanaryScan, Device, Devices, Form, GrantView, LATE_MESSAGES, Opened, OwnDeviceNotice,
    Party, Place, Plant, Read, Scene, Secret,
};

/// The shortest rotation delay (spec section 4.5.7, ADR 0021 Q12).
const MIN_ROTATION_DELAY: Duration = Duration::from_hours(1);
/// The longest rotation delay (spec section 4.5.7, ADR 0021 Q12).
const MAX_ROTATION_DELAY: Duration = Duration::from_hours(48);
/// The offset the timing test moves the clock either side of the deadline.
const ONE_SECOND: Duration = Duration::from_secs(1);

/// The scene seals the control message and the two the notice test opens.
const _: () = assert!(LATE_MESSAGES >= 3);

/// A scene with the second device revoked and the clock one second past every
/// rotation deadline.
async fn rotated_scene(devices: Devices) -> Scene {
    let mut scene = Scene::start(devices).await;
    scene.revoke_the_second_device().await;
    scene.pass_the_rotation_deadline().await;
    scene
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rotation_runs_only_when_the_clock_passes_the_deadline_the_product_drew() {
    let mut scene = Scene::start(Devices::Two).await;
    let version_before = scene.node_registration_version(Device::First).await;
    scene.revoke_the_second_device().await;
    let deadline = scene.rotation_deadline(Device::First).await;
    assert!(
        (MIN_ROTATION_DELAY..=MAX_ROTATION_DELAY).contains(&deadline),
        "the product draws the delay in 1 h to 48 h, drew {deadline:?}"
    );
    scene
        .advance_the_clock_to(deadline.saturating_sub(ONE_SECOND))
        .await;
    assert_eq!(
        scene.node_registration_version(Device::First).await,
        version_before,
        "one second before the deadline no node holds version + 1"
    );
    scene.advance_the_clock_to(deadline + ONE_SECOND).await;
    assert_eq!(
        scene.node_registration_version(Device::First).await,
        version_before + 1,
        "one second after the deadline a node holds version + 1"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_put_with_the_revoked_devices_write_key_is_denied_once_a_node_holds_version_plus_one() {
    let mut scene = Scene::start(Devices::Two).await;
    let version_before = scene.node_registration_version(Device::First).await;
    let key_before = scene.registered_write_public_key(Device::First).await;
    scene.revoke_the_second_device().await;
    assert_eq!(
        scene
            .put_with_the_write_key_the_revoked_device_holds()
            .await,
        Answer::Accepted,
        "control: before the rotation the old write key is still the registered one"
    );
    scene.pass_the_rotation_deadline().await;
    assert_eq!(
        scene.node_registration_version(Device::First).await,
        version_before + 1,
        "precondition: a node holds version + 1"
    );
    assert_ne!(
        scene.registered_write_public_key(Device::First).await,
        key_before,
        "precondition: version + 1 registers another write key"
    );
    assert_eq!(
        scene
            .put_with_the_write_key_the_revoked_device_holds()
            .await,
        Answer::Denied,
        "a Put signed with the write key the revoked device holds is DENIED, built as the control was"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_contact_holds_the_rotated_grant_of_the_account() {
    let mut scene = Scene::start(Devices::Two).await;
    let version_before = scene.node_registration_version(Device::First).await;
    let key_before = scene.registered_write_public_key(Device::First).await;
    scene.revoke_the_second_device().await;
    scene.pass_the_rotation_deadline().await;
    let key_after = scene.registered_write_public_key(Device::First).await;
    assert_ne!(key_after, key_before, "precondition: the key rotated");
    assert_eq!(
        scene.grant_the_contact_holds().await,
        Some(GrantView {
            registration_version: version_before + 1,
            write_public_key: key_after,
        }),
        "the contact holds the grant of registration version + 1 with the new key"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_contacts_next_put_is_accepted_after_the_rotation() {
    let mut scene = rotated_scene(Devices::Two).await;
    assert_eq!(
        scene.contact_puts_to_the_first_device().await,
        Answer::Accepted,
        "the contact writes with the rotated key and the node takes it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_contact_refuses_a_message_labelled_with_the_revoked_key() {
    let mut scene = Scene::start(Devices::Two).await;
    assert_eq!(
        scene
            .contact_opens_a_late_message_of_the_second_device(0)
            .await,
        Opened::Accepted,
        "control: before the contact holds the revoking list the message is opened"
    );
    scene.revoke_the_second_device().await;
    scene.contact_fetches_the_device_list().await;
    assert_eq!(
        scene
            .contact_opens_a_late_message_of_the_second_device(1)
            .await,
        Opened::Refused,
        "from the commit of the revocation a message labelled with the revoked key is refused"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_contact_holds_one_contact_device_notice_for_the_revoked_key() {
    let mut scene = Scene::start(Devices::Two).await;
    assert_eq!(
        scene.contact_device_notices().await,
        0,
        "control: no notice before the revocation"
    );
    scene.revoke_the_second_device().await;
    scene.contact_fetches_the_device_list().await;
    for index in 1..=2 {
        assert_eq!(
            scene
                .contact_opens_a_late_message_of_the_second_device(index)
                .await,
            Opened::Refused,
            "late message {index} is refused"
        );
    }
    assert_eq!(
        scene.contact_device_notices().await,
        1,
        "one pending contact-device notice, not one per refused message"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_revoked_device_raises_its_own_device_notice() {
    let mut scene = Scene::start(Devices::Two).await;
    assert_eq!(
        scene.notice_the_revoked_device_raised().await,
        OwnDeviceNotice::None,
        "control: no notice before the revocation"
    );
    scene.revoke_the_second_device().await;
    scene.pass_the_rotation_deadline().await;
    assert_eq!(
        scene.notice_the_revoked_device_raised().await,
        OwnDeviceNotice::ThisDeviceRemoved,
        "the revoked device learns that it was removed (ADR 0027 section 2.4)"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_revoked_device_sends_nothing() {
    let mut scene = Scene::start(Devices::Two).await;
    let own_version = scene.node_registration_version(Device::Second).await;
    assert!(
        scene.requests_the_second_device_sends().await >= 1,
        "control: the same send before the revocation puts requests on the wire"
    );
    scene.revoke_the_second_device().await;
    scene
        .advance_the_clock_to(MAX_ROTATION_DELAY + ONE_SECOND)
        .await;
    assert_eq!(
        scene.requests_the_second_device_sends().await,
        0,
        "a removed device puts no request on the wire for a send"
    );
    assert_eq!(
        scene.node_registration_version(Device::Second).await,
        own_version,
        "a removed device rotates nothing (W11): past any deadline Q12 allows, its own mailbox keeps its version"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_purges_the_intro_queue_of_the_revoked_device_when_it_holds_the_list() {
    let mut scene = Scene::start(Devices::Two).await;
    assert!(
        scene.intro_blobs_held_for_the_second_device().await > 0,
        "control: the intro queue of the second device holds a blob before the revocation"
    );
    scene.revoke_the_second_device().await;
    assert_eq!(
        scene.intro_blobs_held_for_the_second_device().await,
        0,
        "purged from the commit of the revoking list, before any rotation (D21)"
    );
    scene.pass_the_rotation_deadline().await;
    assert_eq!(
        scene.intro_blobs_held_for_the_second_device().await,
        0,
        "still purged after the rotation"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_refuses_the_intro_read_of_the_revoked_device_when_it_holds_the_list() {
    let mut scene = Scene::start(Devices::Two).await;
    assert_eq!(
        scene.second_device_reads_its_intro_queue().await,
        Read::Served { blobs: 1 },
        "control: the same read before the revocation is served"
    );
    scene.revoke_the_second_device().await;
    assert_eq!(
        scene.second_device_reads_its_intro_queue().await,
        Read::Denied,
        "refused from the commit of the revoking list, before any rotation (D21)"
    );
    scene.pass_the_rotation_deadline().await;
    assert_eq!(
        scene.second_device_reads_its_intro_queue().await,
        Read::Denied,
        "still refused after the rotation"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_node_refuses_a_prekey_batch_of_the_revoked_device() {
    let mut scene = Scene::start(Devices::Two).await;
    assert_eq!(
        scene.second_device_publishes_a_prekey_batch().await,
        Answer::Accepted,
        "control: a fresh batch built the same way before the revocation is taken"
    );
    scene.revoke_the_second_device().await;
    assert_eq!(
        scene.second_device_publishes_a_prekey_batch().await,
        Answer::DeviceNotActive,
        "a node takes no prekey batch from a revoked key (D21, spec section 4.9.4), a fresh batch built as the control was"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_revoked_device_still_reads_its_own_mailbox() {
    let scene = rotated_scene(Devices::Two).await;
    assert_eq!(
        scene.second_device_reads_its_intro_queue().await,
        Read::Denied,
        "precondition: the node already holds the revoking list"
    );
    assert_eq!(
        scene.second_device_reads_its_own_mailbox().await,
        Read::Served { blobs: 1 },
        "a node does not refuse a revoked device's reads (ADR 0021 section 2.6)"
    );
}

/// The versions and public write keys of the mailboxes of the first and the
/// third device before the revocation.
async fn before_values(scene: &Scene) -> [(Device, u64, Vec<u8>); 2] {
    let mut values = [
        (Device::First, 0, Vec::new()),
        (Device::Third, 0, Vec::new()),
    ];
    for entry in &mut values {
        entry.1 = scene.node_registration_version(entry.0).await;
        entry.2 = scene.registered_write_public_key(entry.0).await;
    }
    values
}

#[tokio::test(flavor = "multi_thread")]
async fn each_remaining_sibling_holds_the_rotated_grant_of_the_other() {
    let mut scene = Scene::start(Devices::Three).await;
    let before = before_values(&scene).await;
    scene.revoke_the_second_device().await;
    scene.pass_the_rotation_deadline().await;
    for (device, version_before, key_before) in before {
        let key_after = scene.registered_write_public_key(device).await;
        assert_ne!(key_after, key_before, "{device:?} rotated its write key");
        let holder = if device == Device::First {
            Device::Third
        } else {
            Device::First
        };
        assert_eq!(
            scene.grant_held_by(holder, device).await,
            Some(GrantView {
                registration_version: version_before + 1,
                write_public_key: key_after,
            }),
            "{holder:?} holds the rotated grant of {device:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_revoked_device_is_given_no_rotated_grant() {
    let mut scene = Scene::start(Devices::Three).await;
    let before = before_values(&scene).await;
    scene.revoke_the_second_device().await;
    scene.pass_the_rotation_deadline().await;
    for (device, version_before, key_before) in before {
        assert_eq!(
            scene.grant_held_by(Device::Second, device).await,
            Some(GrantView {
                registration_version: version_before,
                write_public_key: key_before,
            }),
            "the revoked device still holds only the grant of {device:?} that it got at linking"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_identity_of_the_flow_is_a_v2_identity() {
    let scene = rotated_scene(Devices::Two).await;
    let identities = scene.identities().await;
    let parties: BTreeSet<Party> = identities.iter().map(|identity| identity.party).collect();
    assert_eq!(
        parties,
        BTreeSet::from([Party::A, Party::B]),
        "both accounts of the flow are checked"
    );
    for identity in identities {
        let keys = &identity.keys;
        assert_eq!(
            keys.identity_pq_public_key().as_bytes().len(),
            PQ_PUBLIC_KEY_LEN,
            "{:?}: an ML-DSA-87 key of 2 592 bytes",
            identity.party
        );
        let recomputed = AccountId::of(
            keys.identity_public_key(),
            &IdentityPqKeyHash::of(keys.identity_pq_public_key()),
        );
        assert_eq!(
            *keys.account_id(),
            recomputed,
            "{:?}: the AccountId commits to both keys (spec section 3.13.7)",
            identity.party
        );
        assert_eq!(
            identity.envelope_versions_seen,
            vec![2],
            "{:?}: the wire carried envelope v2 and nothing else",
            identity.party
        );
    }
}

/// Fails unless the scan searched every secret, every form and every place.
fn assert_scan_is_complete(scan: &CanaryScan) {
    assert_eq!(
        scan.secrets_searched,
        Secret::ALL.to_vec(),
        "the scan must search every secret"
    );
    assert_eq!(
        scan.forms_searched,
        Form::ALL.to_vec(),
        "the scan must search every form"
    );
    for place in Place::ALL {
        let scanned = scan
            .bytes_scanned
            .iter()
            .find_map(|&(scanned_place, bytes)| (scanned_place == place).then_some(bytes));
        assert!(
            scanned.is_some_and(|bytes| bytes > 0),
            "the scan read no byte in {place:?}: {scanned:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_canary_scan_searches_every_secret_in_every_place_and_form() {
    let scene = rotated_scene(Devices::Two).await;
    assert_scan_is_complete(&scene.canary_scan().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_canary_scan_finds_every_planted_copy() {
    let scene = rotated_scene(Devices::Two).await;
    let mut plants = BTreeSet::new();
    for (secret_index, secret) in Secret::ALL.into_iter().enumerate() {
        for (form_index, form) in Form::ALL.into_iter().enumerate() {
            let place = Place::ALL[(secret_index + form_index) % Place::ALL.len()];
            plants.insert(Plant {
                secret,
                place,
                form,
            });
        }
        for (place_index, place) in Place::ALL.into_iter().enumerate() {
            let form = Form::ALL[(secret_index + place_index) % Form::ALL.len()];
            plants.insert(Plant {
                secret,
                place,
                form,
            });
        }
    }
    let planted: Vec<Plant> = plants.iter().copied().collect();
    let scan = scene.canary_scan_with_planted(&planted).await;
    assert_scan_is_complete(&scan);
    let found: BTreeSet<Plant> = scan.hits.iter().copied().collect();
    assert_eq!(
        found, plants,
        "the scan finds every planted copy, in every place and form, and nothing else"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_canary_scan_finds_no_byte_of_a_secret() {
    let scene = rotated_scene(Devices::Two).await;
    let scan = scene.canary_scan().await;
    assert_scan_is_complete(&scan);
    assert!(scan.hits.is_empty(), "secret bytes found: {:?}", scan.hits);
}
