// SPDX-License-Identifier: AGPL-3.0-only
//! The key a publication lists, and the key it lists again (cases 47, 48, 51
//! and 52): only a key this run listed and kept is listed
//! again, and only under the id the first round gave it. Every other key the
//! lists already hold is refused (ADR 0025 2.8.4, A9 points 1 and 2; ADR 0011
//! section 2.6, merge list, point 4; ADR 0027 sections 2.3 and 2.4).

use pigeon_core::error::CoreError;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::device_list::{DeviceSet, DeviceStatus},
};
use pigeon_proto::directory::ErrorCode;

use super::{Bench, Op, device, floor::is_directory_refusal, new_key};
use crate::{
    linking::Publish,
    own_list::{OwnListError, OwnListOutcome},
};

/// Two fresh keys, the first larger than the second when `first_larger`.
fn ordered_keys(first_larger: bool) -> (DeviceAuthPublicKey, DeviceAuthPublicKey) {
    loop {
        let (first, second) = (new_key(), new_key());
        if (first.serialize() > second.serialize()) == first_larger {
            return (first, second);
        }
    }
}

fn is_signing_error(result: &Result<OwnListOutcome, OwnListError>, expected: RecordError) -> bool {
    matches!(
        result,
        Err(OwnListError::Signing(CoreError::Record(record))) if *record == expected
    )
}

#[tokio::test]
async fn a_key_offered_by_an_earlier_failed_linking_is_never_listed_again_by_a_new_linking() {
    let mut bench = Bench::with_second().await;
    let offered = new_key();
    bench.node.script(&[Publish::Refuse(ErrorCode::Internal)]);
    let refused = bench.link(offered).await;
    assert!(
        is_directory_refusal(&refused, ErrorCode::Internal),
        "the node refused: {:?}",
        refused.as_ref().err()
    );
    let kept = bench.kept_bytes();
    let sent = bench.node.published().len();
    bench.node.script(&[]);

    let again = bench.link(offered).await;

    assert!(is_signing_error(&again, RecordError::DeviceKeyKnown));
    assert_eq!(bench.kept_bytes(), kept, "nothing was kept");
    assert_eq!(bench.node.published().len(), sent, "no request left");
    bench.run(Op::Reconcile).await.unwrap();
    let last = bench.verified(bench.node.published().last().unwrap().clone());
    assert!(
        matches!(
            last.devices().status(&offered),
            Some(DeviceStatus::Revoked(_))
        ),
        "the next list revokes the offered key"
    );
}

#[tokio::test]
async fn a_linking_offering_a_key_only_the_held_or_kept_list_holds_signs_nothing() {
    let sibling_and_own = |bench: &Bench| [bench.second.unwrap(), bench.scene.own_key()];
    // One bench for both keys: a refused linking signs, keeps and sends nothing.
    let mut bench = Bench::with_second().await;
    // The node withholds the newer list: what it serves lacks the sibling.
    bench.node.serve(bench.first.clone());
    let kept = bench.kept_bytes();
    let sent = bench.node.published().len();
    let offered_before = bench.profile().offered_keys().unwrap();
    for index in 0..2 {
        let key = sibling_and_own(&bench)[index];

        let result = bench.link(key).await;

        assert!(
            is_signing_error(&result, RecordError::DeviceKeyKnown),
            "key {index}: {result:?}"
        );
        assert_eq!(bench.kept_bytes(), kept, "key {index}");
        assert_eq!(bench.node.published().len(), sent, "key {index}");
        assert_eq!(
            bench.profile().offered_keys().unwrap(),
            offered_before,
            "key {index}: the offered keys are unchanged"
        );
    }
}

#[tokio::test]
async fn a_sibling_on_the_id_of_the_listed_key_ends_the_linking_and_shadows_nobody() {
    for listed_larger in [true, false] {
        let mut bench = Bench::with_second().await;
        let (listed, sibling) = ordered_keys(listed_larger);
        let sent = bench.node.published().len();
        // The first round lists the key under id 3; the node refuses it, and a
        // sibling device has taken id 3 meanwhile.
        let mut devices = bench.scene.first_devices();
        devices.add(device(2), bench.second.unwrap()).unwrap();
        devices.add(device(3), sibling).unwrap();
        let served = bench.scene.list(5, &devices);
        bench.node.script(&[Publish::Stale(5)]);
        bench.node.serve_when_stale(vec![served]);

        let result = bench.link(listed).await;

        let expected = if listed_larger {
            RecordError::DeviceIdTaken(3)
        } else {
            RecordError::DeviceKeyKnown
        };
        assert!(
            is_signing_error(&result, expected),
            "listed larger {listed_larger}: {result:?}"
        );
        assert_eq!(
            bench.node.published().len() - sent,
            1,
            "listed larger {listed_larger}: one list was sent, and refused"
        );
        let served = bench.verified(bench.node.served().unwrap());
        assert_eq!(
            served.devices().status(&sibling),
            Some(DeviceStatus::Active(device(3))),
            "listed larger {listed_larger}: the sibling stays active"
        );
    }
}

#[tokio::test]
async fn a_stale_round_lists_the_key_again_under_the_id_of_the_first_round() {
    let mut bench = Bench::with_second().await;
    let listed = new_key();
    let sibling = bench.sibling(5, &[]);
    bench.node.script(&[Publish::Stale(5)]);
    bench.node.serve_when_stale(vec![sibling]);

    let outcome = bench.link(listed).await.unwrap();

    assert_eq!(
        outcome,
        OwnListOutcome::Published {
            version: 6,
            device_id: Some(device(3)),
        }
    );
    let last = bench.verified(bench.node.published().last().unwrap().clone());
    assert_eq!(
        last.devices().status(&listed),
        Some(DeviceStatus::Active(device(3)))
    );
}

#[tokio::test]
async fn a_stale_round_of_a_recovery_lists_the_key_again_under_the_id_of_the_first_round() {
    let mut bench = Bench::recovering();
    let mut devices = DeviceSet::new();
    devices.add(device(2), new_key()).unwrap();
    let sibling = bench.scene.list(5, &devices);
    bench.node.script(&[Publish::Stale(5)]);
    bench.node.serve_when_stale(vec![sibling]);

    let outcome = bench.list_recovering().await.unwrap();

    let own_id = bench.scene.own_id();
    assert_eq!(
        outcome,
        OwnListOutcome::Published {
            version: 6,
            device_id: Some(own_id),
        }
    );
    let last = bench.verified(bench.node.published().last().unwrap().clone());
    assert_eq!(
        last.devices().status(&bench.scene.own_key()),
        Some(DeviceStatus::Active(own_id))
    );
}
