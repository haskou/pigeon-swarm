// SPDX-License-Identifier: AGPL-3.0-only
//! The bound of lists and the proof a refusal needs (cases 8 to 12): a
//! `STALE` or a `CONFLICT` is believed only as far as a verified list that a
//! node serves shows it (ADR 0014 section 2.9; ADR 0025 LV15).

use super::{Bench, MULTI_ROUND, OPS, new_key};
use crate::{
    linking::Publish,
    own_list::{OwnListError, OwnListOutcome},
};

/// Lists a sibling device signed, served one after the other as the node
/// refuses.
fn siblings(bench: &Bench) -> Vec<Vec<u8>> {
    vec![
        bench.sibling(5, &[]),
        bench.sibling(8, &[]),
        bench.sibling(11, &[]),
    ]
}

#[tokio::test]
async fn at_most_three_lists_are_signed_per_publication_on_every_operation() {
    for op in MULTI_ROUND {
        let mut bench = Bench::with_second().await;
        let before = bench.node.published().len();
        bench.node.script(&[
            Publish::Stale(5),
            Publish::Stale(8),
            Publish::Stale(11),
            Publish::Accept,
        ]);
        bench.node.serve_when_stale(siblings(&bench));

        let result = bench.run(op).await;

        assert!(
            matches!(result, Err(OwnListError::VersionFloorNotReached)),
            "{op:?} stops at the bound"
        );
        assert_eq!(bench.node.published().len() - before, 3, "{op:?}");
    }
}

#[tokio::test]
async fn the_third_list_of_a_publication_is_still_taken() {
    for op in MULTI_ROUND {
        let mut bench = Bench::with_second().await;
        let before = bench.node.published().len();
        bench.node.script(&[Publish::Stale(5), Publish::Stale(8)]);
        bench.node.serve_when_stale(siblings(&bench));

        let result = bench.run(op).await;

        assert!(
            matches!(result, Ok(OwnListOutcome::Published { .. })),
            "{op:?} ends on its third list"
        );
        assert_eq!(bench.node.published().len() - before, 3, "{op:?}");
    }
}

#[tokio::test]
async fn a_stale_report_above_the_served_list_signs_nothing_more_on_every_operation() {
    for op in OPS {
        let mut bench = Bench::with_second().await;
        let before = bench.node.published().len();
        let served = bench.sibling(5, &[]);
        bench.node.script(&[Publish::Stale(6)]);
        bench.node.serve_when_stale(vec![served]);

        let result = bench.run(op).await;

        assert!(
            matches!(result, Err(OwnListError::StaleNotConfirmed)),
            "{op:?}: a node that reports 6 serves a list above 5"
        );
        assert_eq!(bench.node.published().len() - before, 1, "{op:?}");
    }
}

#[tokio::test]
async fn a_stale_served_list_no_newer_than_the_floor_signs_nothing_more_on_every_operation() {
    for op in OPS {
        for (kept_again, served_version) in [(false, 2), (false, 1), (true, 2), (true, 3)] {
            let mut bench = Bench::with_second().await;
            if kept_again {
                bench.link(new_key()).await.unwrap();
            }
            let floor = bench.kept_version();
            let before = bench.node.published().len();
            let served = bench.sibling(served_version, &[]);
            bench.node.script(&[Publish::Stale(served_version)]);
            bench.node.serve_when_stale(vec![served]);

            let result = bench.run(op).await;

            assert!(
                matches!(result, Err(OwnListError::StaleNotConfirmed)),
                "{op:?}: served {served_version} against floor {floor}"
            );
            assert_eq!(bench.node.published().len() - before, 1);
        }
    }
}

#[tokio::test]
async fn a_stale_served_list_above_the_floor_signs_once_more_above_it() {
    for op in MULTI_ROUND {
        let mut bench = Bench::with_second().await;
        let served = bench.sibling(3, &[]);
        bench.node.script(&[Publish::Stale(3)]);
        bench.node.serve_when_stale(vec![served]);

        bench.run(op).await.unwrap();

        assert_eq!(bench.published_versions(), [2, 3, 4], "{op:?}");
    }
}

#[tokio::test]
async fn a_conflict_with_no_newer_list_or_no_new_entry_ends_the_publication_on_every_operation() {
    for op in OPS {
        let mut bench = Bench::with_second().await;
        let before = bench.node.published().len();
        bench.node.script(&[Publish::Conflict]);

        let unchanged = bench.run(op).await;

        assert!(
            matches!(unchanged, Err(OwnListError::ConflictNotResolved)),
            "{op:?}: the node serves nothing newer"
        );
        assert_eq!(bench.node.published().len() - before, 1);

        let mut bench = Bench::with_second().await;
        let before = bench.node.published().len();
        let newer = bench.sibling(5, &[]);
        bench.node.script(&[Publish::Conflict]);
        bench.node.serve_when_stale(vec![newer]);

        let nothing_new = bench.run(op).await;

        assert!(
            matches!(nothing_new, Err(OwnListError::ConflictNotResolved)),
            "{op:?}: a newer list that adds no entry"
        );
        assert_eq!(bench.node.published().len() - before, 1);

        // The list adds an entry but is not above the one the round was built
        // from (the node served the first list, version 1, before the refusal).
        let mut bench = Bench::with_second().await;
        let before = bench.node.published().len();
        bench.node.serve(bench.first.clone());
        let not_newer = bench.sibling(1, &[new_key()]);
        bench.node.script(&[Publish::Conflict]);
        bench.node.serve_when_stale(vec![not_newer]);

        let nothing_newer = bench.run(op).await;

        assert!(
            matches!(nothing_newer, Err(OwnListError::ConflictNotResolved)),
            "{op:?}: a list with a new entry that is not newer"
        );
        assert_eq!(bench.node.published().len() - before, 1);
    }
}

#[tokio::test]
async fn a_conflict_with_kept_above_served_merges_the_newer_list_and_signs_above_kept() {
    for op in MULTI_ROUND {
        let mut bench = Bench::with_second().await;
        let added = new_key();
        let newer = bench.sibling(2, &[added]);
        bench.node.serve(bench.first.clone());
        bench.node.script(&[Publish::Conflict]);
        bench.node.serve_when_stale(vec![newer]);

        bench.run(op).await.unwrap();

        let published = bench.node.published();
        let signed = bench.verified(published.last().unwrap().clone());
        assert_eq!(
            bench.published_versions(),
            [2, 3, 4],
            "{op:?}: each list above the kept one"
        );
        assert!(signed.devices().status(&added).is_some(), "{op:?}");
    }
}
