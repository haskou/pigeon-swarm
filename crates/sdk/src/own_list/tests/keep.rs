// SPDX-License-Identifier: AGPL-3.0-only
//! What is kept before a request leaves, and what is kept with it (cases 6, 7,
//! 16 and 17): the exact bytes, the unconfirmed mark of a recovery's first
//! list, and the rotation mark of a published revocation (ADR 0027 sections
//! 2.3 and 2.8; ADR 0021 section 2.6).

use pigeon_store::error::{OwnRecordError, StoreError};

use super::{Bench, MULTI_ROUND, OPS, Op};
use crate::{
    error::{SdkError, StoreCause},
    linking::Publish,
    own_list::OwnListError,
};

const RECORDS: &str = "own.records.v1";

#[tokio::test]
async fn the_list_is_kept_before_its_request_leaves_on_every_operation() {
    for op in OPS {
        let mut bench = Bench::with_second().await;
        bench.node.script(&[Publish::Hang { stored: false }]);

        bench.abandon_at_request(op, 2).await;

        let sent = bench.node.published().last().unwrap().clone();
        assert_eq!(
            bench.kept_bytes(),
            sent,
            "{op:?}: the bytes on the wire are kept"
        );
    }
}

#[tokio::test]
async fn a_damaged_kept_record_signs_nothing_and_sends_nothing() {
    // One bench for every turn: a refusal changes no state, so the damaged
    // record is what each operation meets.
    let mut bench = Bench::with_second().await;
    let before = bench.node.published().len();
    bench.scene.damage(RECORDS, b"damaged");
    for op in OPS {
        let result = bench.run(op).await;

        assert!(
            matches!(
                result,
                Err(OwnListError::Sdk(SdkError::Store(StoreCause(
                    StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed)
                ))))
            ),
            "{op:?}: {:?}",
            result.as_ref().err()
        );
        assert_eq!(
            bench.node.published().len(),
            before,
            "{op:?}: nothing was sent"
        );
    }
}

#[tokio::test]
async fn the_unconfirmed_mark_is_set_only_when_no_records_are_held_and_carried_after() {
    let mut bench = Bench::recovering();
    bench
        .node
        .script(&[Publish::Stale(5), Publish::Hang { stored: false }]);
    let sibling = {
        let mut devices = pigeon_crypto::identity_records::device_list::DeviceSet::new();
        devices.add(super::device(2), super::new_key()).unwrap();
        bench.scene.list(5, &devices)
    };
    bench.node.serve_when_stale(vec![sibling]);
    assert_eq!(bench.scene.profile.listing_unconfirmed(), Ok(false));

    let node = bench.node.clone();
    tokio::select! {
        result = bench.list_recovering() => panic!("the second request must hang: {}", result.is_ok()),
        () = super::wait_for_publishes(&node, 2) => {}
    }

    assert_eq!(bench.published_versions(), [2, 6]);
    assert_eq!(
        bench.scene.profile.listing_unconfirmed(),
        Ok(true),
        "the first keep set the mark and the second carried it"
    );
}

#[tokio::test]
async fn a_recovery_that_holds_records_sets_no_mark() {
    let mut bench = Bench::recovering();
    bench
        .scene
        .keep_plain(&bench.first)
        .expect("the first list is held");
    bench.node.script(&[Publish::Hang { stored: false }]);
    let node = bench.node.clone();

    tokio::select! {
        result = bench.list_recovering() => panic!("the request must hang: {}", result.is_ok()),
        () = super::wait_for_publishes(&node, 1) => {}
    }

    assert_eq!(bench.scene.profile.listing_unconfirmed(), Ok(false));
}

#[tokio::test]
async fn reconcile_or_linking_on_a_profile_with_no_kept_records_never_sets_the_mark() {
    for op in [Op::Reconcile, Op::Linking] {
        let mut bench = Bench::recovering();
        bench.second = Some(super::new_key());

        let result = bench.run(op).await;

        assert!(result.is_ok(), "{op:?} publishes: {:?}", result.err());
        assert_eq!(bench.scene.profile.has_kept_records(), Ok(true), "{op:?}");
        assert_eq!(
            bench.scene.profile.listing_unconfirmed(),
            Ok(false),
            "{op:?}"
        );
    }
}

fn mark(bench: &Bench) -> Option<Vec<Vec<u8>>> {
    bench.scene.rotation_mark_keys()
}

#[tokio::test]
async fn a_published_revocation_writes_the_rotation_mark_in_the_keep_transaction() {
    let mut bench = Bench::with_second().await;
    let second = bench.second.unwrap();
    assert_eq!(mark(&bench), None, "a linking starts no rotation");
    bench.node.script(&[Publish::Hang { stored: false }]);

    bench.abandon_at_request(Op::RevokeDevice, 2).await;

    assert_eq!(
        mark(&bench),
        Some(vec![second.serialize().to_vec()]),
        "the mark is written before the request leaves, with the list"
    );
}

#[tokio::test]
async fn an_operation_that_revokes_no_other_key_writes_no_rotation_mark() {
    for op in MULTI_ROUND {
        if op == Op::RevokeDevice {
            continue;
        }
        let mut bench = Bench::with_second().await;
        bench.run(op).await.unwrap();
        assert_eq!(mark(&bench), None, "{op:?}");
    }
    let mut bench = Bench::with_second().await;
    bench.run(Op::RevokeOwn).await.unwrap();
    assert_eq!(
        mark(&bench),
        None,
        "a removed device is not a remaining device"
    );
}
