// SPDX-License-Identifier: AGPL-3.0-only
//! The failure rule of A9 (ADR 0025 section 2.8.4, "A9 when the publication
//! fails"; card PS-710) with real signed records and a real profile; only the
//! directory wire is scripted. After a publication that may have reached a node
//! the next own list is signed above `max(kept, held, fetched)` and revokes the
//! key the failed list offered. Each test names the behaviour it holds.

use std::time::Duration;

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::device_list::{DeviceStatus, VerifiedDeviceList},
};
use pigeon_net::directory::ErrorCode;
use pigeon_store::offered_keys::OfferedKeys;

use super::{
    super::listing::{Known, PublishContext, publish_listing},
    confirmed, device, grants_held, publishes, sibling_lists, verified,
};
use crate::{
    linking::{
        GrantSender, PENDING_LINKING_TIMEOUT,
        existing::{
            LinkedDevice, StepFourError,
            tests::scene::{Publish, Scene, permanent_key},
        },
        test_support::write_grant,
    },
    profile::{ProfileError, own_records::MAX_LISTING_ATTEMPTS},
};

fn offered(scene: &Scene) -> OfferedKeys {
    scene.profile.offered_keys().expect("offered keys")
}

fn kept_list(scene: &Scene) -> VerifiedDeviceList {
    let account_id = scene.existing.account.account_id().expect("account id");
    scene
        .profile
        .published_records(&account_id)
        .expect("records")
        .expect("kept")
        .device_list()
        .clone()
}

fn served_version(scene: &Scene) -> u64 {
    verified(scene, &scene.node.served().expect("the node serves a list")).version()
}

fn last_published(scene: &Scene) -> VerifiedDeviceList {
    let published = scene.node.published();
    verified(scene, published.last().expect("a list was published"))
}

/// The user links again: a new pending linking on the same profile and node,
/// with the network back and the script empty. Returns the new key and the
/// result of step four.
async fn link_again(
    scene: &mut Scene,
) -> (
    DeviceAuthPublicKey,
    Result<Option<LinkedDevice>, StepFourError>,
) {
    scene.node.script(&[]);
    scene.node.allow_all_fetches();
    scene.link_again(Vec::new()).await;
    let second = permanent_key();
    let grants = [write_grant(b"public", scene.clock.as_ref())];
    scene.held_and_confirmed(&second, &grants);
    let result = scene.apply().await;
    (second, result)
}

/// One way the publication of the first list can end, with the setup of the
/// scripted node that produces it.
struct Ending {
    name: &'static str,
    script: Vec<Publish>,
    /// Versions of the lists the node serves after each `STALE`.
    served_when_stale: Vec<u64>,
    /// Fetches allowed before the network fails.
    fetches_allowed: Option<usize>,
    /// Moves the clock past the deadline at each `STALE`.
    deadline_passes_at_stale: bool,
    /// Whether the error is the one this ending is named for.
    is_expected: fn(&StepFourError) -> bool,
}

fn endings() -> Vec<Ending> {
    let base = |name, script: Vec<Publish>, is_expected: fn(&StepFourError) -> bool| Ending {
        name,
        script,
        served_when_stale: Vec::new(),
        fetches_allowed: None,
        deadline_passes_at_stale: false,
        is_expected,
    };
    vec![
        base("conflict", vec![Publish::Conflict], |error| {
            matches!(error, StepFourError::DeviceListConflict)
        }),
        base(
            "a refusal with another code",
            vec![Publish::Refuse(ErrorCode::Invalid)],
            |error| matches!(error, StepFourError::Refused(_)),
        ),
        base(
            "an internal error of the node",
            vec![Publish::Refuse(ErrorCode::Internal)],
            |error| matches!(error, StepFourError::Refused(_)),
        ),
        base(
            "a lost answer, nothing stored",
            vec![Publish::Lost { stored: false }],
            |error| matches!(error, StepFourError::OutcomeUnknown),
        ),
        Ending {
            fetches_allowed: Some(1),
            ..base(
                "a lost answer, stored, and the fetch afterwards fails",
                vec![Publish::Lost { stored: true }],
                |error| matches!(error, StepFourError::OutcomeUnknown),
            )
        },
        // The shape of SL-PS714 finding 1: the node answered `STALE`, the list
        // may be out, and the fetch that follows fails with the variant that
        // also stands for errors before the first request.
        Ending {
            served_when_stale: vec![5],
            fetches_allowed: Some(1),
            ..base(
                "a stale answer and a failing fetch",
                vec![Publish::Stale(5)],
                |error| matches!(error, StepFourError::Sdk(_)),
            )
        },
        base(
            "a stale answer that the served list does not confirm",
            vec![Publish::Stale(u64::MAX - 1)],
            |error| matches!(error, StepFourError::StaleNotConfirmed),
        ),
        Ending {
            served_when_stale: vec![5, 6, 7],
            ..base(
                "a node that keeps answering stale",
                vec![Publish::Stale(5), Publish::Stale(6), Publish::Stale(7)],
                |error| matches!(error, StepFourError::VersionFloorNotReached),
            )
        },
        Ending {
            served_when_stale: vec![5],
            deadline_passes_at_stale: true,
            ..base(
                "the deadline after a stale answer",
                vec![Publish::Stale(5)],
                |error| matches!(error, StepFourError::DeadlineOver),
            )
        },
    ]
}

/// A scene whose first linking ended as `ending` says, with the key it offered.
async fn failed_linking(ending: &Ending) -> (Scene, DeviceAuthPublicKey) {
    let first = permanent_key();
    let mut scene = confirmed(&first).await;
    scene.node.script(&ending.script);
    if !ending.served_when_stale.is_empty() {
        let lists = sibling_lists(&scene, &ending.served_when_stale);
        scene.node.serve_when_stale(lists);
    }
    if let Some(allowed) = ending.fetches_allowed {
        scene.node.fail_fetches_after(allowed);
    }
    if ending.deadline_passes_at_stale {
        scene
            .node
            .advance_when_stale(&scene.monotonic, PENDING_LINKING_TIMEOUT);
    }
    let error = scene.apply().await.err().unwrap_or_else(|| {
        panic!("{}: the linking was expected to fail", ending.name);
    });
    assert!(
        (ending.is_expected)(&error),
        "{}: unexpected error {error:?}",
        ending.name
    );
    (scene, first)
}

#[tokio::test]
async fn after_any_ending_of_the_publication_that_may_have_reached_a_node_the_next_linking_revokes_the_offered_key()
 {
    for ending in endings() {
        let (mut scene, first) = failed_linking(&ending).await;
        assert!(
            offered(&scene).contains(&first),
            "{}: the offered key is recorded",
            ending.name
        );
        let kept = kept_list(&scene).version();
        let floor = kept.max(served_version(&scene));
        let published_before = publishes(&scene);

        let (second, linked) = link_again(&mut scene).await;

        let linked = linked.expect("applied").expect("linked");
        assert_eq!(
            linked.list_version(),
            floor + 1,
            "{}: signed above max(kept, held, fetched)",
            ending.name
        );
        assert_eq!(publishes(&scene), published_before + 1, "{}", ending.name);
        let list = last_published(&scene);
        assert_eq!(
            list.devices().status(&first),
            Some(DeviceStatus::Revoked(device(2))),
            "{}: the offered key is revoked",
            ending.name
        );
        assert_eq!(
            list.devices().status(&second),
            Some(DeviceStatus::Active(device(2))),
            "{}: the id of the revoked key is free again",
            ending.name
        );
        assert!(
            offered(&scene).is_empty(),
            "{}: a settled linking leaves no offered key",
            ending.name
        );
        assert_eq!(grants_held(&scene), 1, "{}", ending.name);
    }
}

#[tokio::test]
async fn linking_fails_at_publish_the_user_links_again_and_the_second_linking_has_a_fresh_version_and_the_first_key_stays_revoked()
 {
    let first = permanent_key();
    let mut scene = confirmed(&first).await;
    scene.node.script(&[Publish::Conflict]);
    assert!(matches!(
        scene.apply().await,
        Err(StepFourError::DeviceListConflict)
    ));
    assert_eq!(kept_list(&scene).version(), 2, "the refused list was kept");
    assert_eq!(grants_held(&scene), 0);

    let (second, linked) = link_again(&mut scene).await;

    let linked = linked.expect("applied").expect("linked");
    assert_eq!(linked.list_version(), 3, "above the kept version 2");
    let published = scene.node.published();
    assert_eq!(published.len(), 2);
    assert_eq!(verified(&scene, &published[0]).version(), 2);
    assert_eq!(
        verified(&scene, &published[0]).devices().status(&first),
        Some(DeviceStatus::Active(device(2))),
        "the first list is the one that offered the key"
    );
    let second_list = verified(&scene, &published[1]);
    assert_eq!(second_list.version(), 3);
    assert_eq!(
        second_list.devices().status(&first),
        Some(DeviceStatus::Revoked(device(2)))
    );
    assert_eq!(
        second_list.devices().status(&second),
        Some(DeviceStatus::Active(device(2)))
    );
    assert_eq!(kept_list(&scene).version(), 3);
    assert_eq!(
        kept_list(&scene).devices().status(&first),
        Some(DeviceStatus::Revoked(device(2))),
        "the kept list keeps the tombstone"
    );
}

#[tokio::test]
async fn the_kept_list_is_neither_published_again_nor_replaced_by_another_at_its_version() {
    let first = permanent_key();
    let mut scene = confirmed(&first).await;
    scene.node.script(&[Publish::Conflict]);
    let _ = scene.apply().await;
    let kept_bytes = scene.node.published().remove(0);

    let (_, linked) = link_again(&mut scene).await;
    linked.expect("applied").expect("linked");

    let published = scene.node.published();
    assert_eq!(published.len(), 2);
    assert_eq!(published[0], kept_bytes);
    assert_ne!(
        published[1], kept_bytes,
        "the kept bytes list the offered key and are not sent again"
    );
    assert_ne!(
        verified(&scene, &published[1]).version(),
        verified(&scene, &published[0]).version(),
        "no second list at the kept version (a fork)"
    );
}

#[tokio::test]
async fn a_lost_answer_where_the_node_stored_the_list_is_ended_by_the_next_linking_with_the_key_revoked_at_the_node()
 {
    let first = permanent_key();
    let mut scene = confirmed(&first).await;
    scene.node.fail_fetches_after(1);
    scene.node.script(&[Publish::Lost { stored: true }]);
    assert!(matches!(
        scene.apply().await,
        Err(StepFourError::OutcomeUnknown)
    ));
    assert_eq!(grants_held(&scene), 0, "the grants were dropped");
    let at_node = verified(&scene, &scene.node.served().expect("served"));
    assert_eq!(
        at_node.devices().status(&first),
        Some(DeviceStatus::Active(device(2))),
        "the node took the list that offers the key"
    );

    let (second, linked) = link_again(&mut scene).await;

    let linked = linked.expect("applied").expect("linked");
    assert_eq!(linked.list_version(), 3);
    let at_node = verified(&scene, &scene.node.served().expect("served"));
    assert_eq!(at_node.version(), 3);
    assert_eq!(
        at_node.devices().status(&first),
        Some(DeviceStatus::Revoked(device(2))),
        "every contact and node that joined v2 learns the tombstone"
    );
    assert_eq!(
        at_node.devices().status(&second),
        Some(DeviceStatus::Active(device(2)))
    );
}

#[tokio::test]
async fn a_kill_in_the_middle_of_the_publish_leaves_the_offered_key_recorded_for_the_next_start() {
    let first = permanent_key();
    let mut scene = confirmed(&first).await;
    scene.node.script(&[Publish::Hang { stored: true }]);
    // The outer limit is the kill: the future is dropped while the request is
    // in flight, as the process would be.
    let killed = tokio::time::timeout(Duration::from_millis(300), scene.apply()).await;
    assert!(killed.is_err(), "the publish never answered");
    assert_eq!(publishes(&scene), 1, "the request had left the device");

    scene.restart_profile();

    assert!(
        offered(&scene).contains(&first),
        "the key survives the restart"
    );
    assert_eq!(kept_list(&scene).version(), 2);
    let (second, linked) = link_again(&mut scene).await;
    let linked = linked.expect("applied").expect("linked");
    assert_eq!(linked.list_version(), 3);
    let list = last_published(&scene);
    assert_eq!(
        list.devices().status(&first),
        Some(DeviceStatus::Revoked(device(2)))
    );
    assert_eq!(
        list.devices().status(&second),
        Some(DeviceStatus::Active(device(2)))
    );
}

#[tokio::test]
async fn a_successful_linking_leaves_no_offered_key_and_the_next_list_revokes_nothing() {
    let first = permanent_key();
    let mut scene = confirmed(&first).await;
    scene.apply().await.expect("applied").expect("linked");
    assert!(offered(&scene).is_empty(), "cleared with the grants");
    assert_eq!(grants_held(&scene), 1);

    let (second, linked) = link_again(&mut scene).await;

    linked.expect("applied").expect("linked");
    let list = last_published(&scene);
    assert_eq!(list.version(), 3);
    assert_eq!(
        list.devices().status(&first),
        Some(DeviceStatus::Active(device(2))),
        "a linked device is not revoked by a later linking"
    );
    assert_eq!(
        list.devices().status(&second),
        Some(DeviceStatus::Active(device(3)))
    );
}

#[tokio::test]
async fn an_answer_lost_after_the_node_stored_the_list_and_resolved_by_a_fetch_clears_the_key() {
    let first = permanent_key();
    let mut scene = confirmed(&first).await;
    scene.node.script(&[Publish::Lost { stored: true }]);
    scene.apply().await.expect("applied").expect("linked");
    assert!(offered(&scene).is_empty());
    assert_eq!(grants_held(&scene), 1);
}

#[tokio::test]
async fn grants_that_cannot_be_stored_after_the_publication_clear_the_key_and_store_none() {
    let first = permanent_key();
    let mut scene = confirmed(&first).await;
    // A grant of the same network with another mailbox is held under the
    // address of the device: the store refuses the grant of the reply.
    let account_id = scene.existing.account.account_id().expect("account id");
    let sender = GrantSender::of_device(&account_id, &first);
    scene
        .profile
        .store_linked_device_grants(
            &sender,
            &[write_grant(b"public", scene.clock.as_ref())],
            &first,
        )
        .expect("a grant is held already");

    let failed = scene.apply().await;

    assert!(matches!(
        failed,
        Err(StepFourError::GrantsNotStored(ProfileError::Store(_)))
    ));
    assert_eq!(
        kept_list(&scene).devices().status(&first),
        Some(DeviceStatus::Active(device(2))),
        "the device is listed and linked"
    );
    assert!(
        offered(&scene).is_empty(),
        "a listed device is not revoked by the next list"
    );
    assert_eq!(grants_held(&scene), 1, "the grant held before stays alone");
}

#[tokio::test]
async fn the_next_list_is_signed_above_the_highest_of_the_kept_held_and_fetched_versions() {
    // The kept list is v2 in every case; the held list or the fetched list is
    // higher in two of them.
    for (name, held_version, fetched_version, expected) in [
        ("kept is the highest", 1_u64, 1_u64, 3_u64),
        ("held is the highest", 9, 1, 10),
        ("fetched is the highest", 1, 9, 10),
        ("held equals kept", 2, 1, 3),
    ] {
        let first = permanent_key();
        let mut scene = confirmed(&first).await;
        scene.node.script(&[Publish::Conflict]);
        let _ = scene.apply().await;
        scene.node.script(&[]);
        let devices = scene.existing.verified_list.devices().clone();
        scene
            .node
            .serve(scene.existing.signed_list(fetched_version, &devices));
        let held = verified(&scene, &scene.existing.signed_list(held_version, &devices));
        scene.link_again(Vec::new()).await;
        let second = permanent_key();
        let grants = [write_grant(b"public", scene.clock.as_ref())];
        scene.held_and_confirmed(&second, &grants);

        let linked = scene
            .apply_held(&held)
            .await
            .expect("applied")
            .expect("linked");

        assert_eq!(linked.list_version(), expected, "{name}");
        assert_eq!(
            last_published(&scene).devices().status(&first),
            Some(DeviceStatus::Revoked(device(2))),
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_second_failure_keeps_only_the_new_key_recorded_and_the_first_stays_revoked() {
    let first = permanent_key();
    let mut scene = confirmed(&first).await;
    scene.node.script(&[Publish::Conflict]);
    let _ = scene.apply().await;

    scene.node.script(&[Publish::Conflict]);
    scene.link_again(Vec::new()).await;
    let second = permanent_key();
    scene.held_and_confirmed(&second, &[]);
    assert!(matches!(
        scene.apply().await,
        Err(StepFourError::DeviceListConflict)
    ));

    let recorded = offered(&scene);
    assert!(
        !recorded.contains(&first),
        "the kept list revokes the first key, so its entry is cleared"
    );
    assert!(recorded.contains(&second));
    assert_eq!(recorded.len(), 1);
    let kept = kept_list(&scene);
    assert_eq!(kept.version(), 3);
    assert_eq!(
        kept.devices().status(&first),
        Some(DeviceStatus::Revoked(device(2)))
    );

    let (third, linked) = link_again(&mut scene).await;

    let linked = linked.expect("applied").expect("linked");
    assert_eq!(linked.list_version(), 4);
    let list = last_published(&scene);
    for revoked in [&first, &second] {
        assert!(matches!(
            list.devices().status(revoked),
            Some(DeviceStatus::Revoked(_))
        ));
    }
    assert_eq!(
        list.devices().status(&third),
        Some(DeviceStatus::Active(device(2)))
    );
}

#[tokio::test]
async fn a_publication_that_cannot_start_signs_and_records_nothing() {
    // Outside the rule: no request left the device (the deadline was over
    // before the first one), so no list was kept and no key was recorded.
    let key = permanent_key();
    let mut scene = confirmed(&key).await;
    let deadline = scene.device.pending().expect("pending").deadline();
    scene.monotonic.advance(PENDING_LINKING_TIMEOUT);
    let account_id = scene.existing.account.account_id().expect("account id");
    let context = PublishContext {
        account: &scene.existing.account,
        account_id: &account_id,
        keys: scene.existing.doc.keys(),
        profile: &scene.profile,
        identity_doc_bytes: &scene.existing.identity_doc,
        clock: scene.monotonic.as_ref(),
        deadline,
    };
    let known = Known::of(
        &scene.profile,
        &account_id,
        &scene.existing.verified_list,
        &scene.existing.verified_list,
    )
    .expect("known");

    let failed = publish_listing(
        &mut scene.directory,
        &context,
        &super::super::OfferedListing::for_test(key),
        known,
    )
    .await;

    assert!(matches!(failed, Err(StepFourError::DeadlineOver)));
    assert!(offered(&scene).is_empty());
    assert_eq!(kept_list(&scene).version(), 1, "nothing was kept");
    assert_eq!(publishes(&scene), 0);
}

#[test]
fn linking_and_recovery_publish_at_most_the_same_number_of_lists() {
    // ADR 0025 LV15: one value for both loops (`recovery::MAX_LISTING_ATTEMPTS`
    // is this constant, re-exported).
    assert_eq!(MAX_LISTING_ATTEMPTS, 3);
    assert_eq!(
        crate::recovery::MAX_LISTING_ATTEMPTS,
        MAX_LISTING_ATTEMPTS,
        "recovery"
    );
}
