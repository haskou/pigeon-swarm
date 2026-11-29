// SPDX-License-Identifier: AGPL-3.0-only
//! The floor of the next list (cases 1 to 5): it is the kept list, joined to
//! every verified list seen, and nothing else. A list that may have reached a
//! node is never signed again at its version, whichever operation comes next.

use pigeon_core::error::CoreError;
use pigeon_crypto::error::RecordError;
use pigeon_proto::directory::ErrorCode;

use super::{Bench, OPS, Op, new_key};
use crate::{error::TransportError, linking::Publish, own_list::OwnListError};

/// Whether `result` ended with the refusal of the directory with `code`, which
/// served no list (`current` is `None`).
pub(super) fn is_directory_refusal<T>(result: &Result<T, OwnListError>, code: ErrorCode) -> bool {
    matches!(
        result,
        Err(OwnListError::Refused(TransportError::DirectoryRefused { code: refused, current: None }))
            if *refused == code
    )
}

fn distinct(versions: &[u64]) -> bool {
    let mut sorted = versions.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.len() == versions.len()
}

#[tokio::test]
async fn a_list_whose_answer_was_lost_is_never_signed_again_at_its_version_by_any_next_operation() {
    for lost in OPS {
        let mut bench = Bench::with_second().await;
        bench.node.script(&[Publish::Lost { stored: true }]);
        let _ = bench.run(lost).await;
        bench.node.script(&[]);

        for next in OPS {
            let _ = bench.run(next).await;
        }

        let versions = bench.published_versions();
        assert!(
            distinct(&versions),
            "{lost:?} lost, then every operation: versions {versions:?}"
        );
    }
}

/// How the scripted node refuses `code` on a publish request.
const fn refusal(code: ErrorCode) -> Publish {
    match code {
        ErrorCode::Stale => Publish::Stale(1),
        ErrorCode::Conflict => Publish::Conflict,
        ErrorCode::Unspecified
        | ErrorCode::Invalid
        | ErrorCode::UnknownAccount
        | ErrorCode::DeviceNotActive
        | ErrorCode::NotFound
        | ErrorCode::QuotaExceeded
        | ErrorCode::RegistrationClosed
        | ErrorCode::Internal
        | ErrorCode::NetworkNotListed => Publish::Refuse(code),
    }
}

/// Every code of the directory protocol. The `match` in [`refusal`] has no
/// wildcard, so a new code does not compile until it is listed there, and this
/// list is checked against the codes the protocol decodes.
const CODES: [ErrorCode; 11] = [
    ErrorCode::Unspecified,
    ErrorCode::Invalid,
    ErrorCode::Stale,
    ErrorCode::Conflict,
    ErrorCode::UnknownAccount,
    ErrorCode::DeviceNotActive,
    ErrorCode::NotFound,
    ErrorCode::QuotaExceeded,
    ErrorCode::RegistrationClosed,
    ErrorCode::Internal,
    ErrorCode::NetworkNotListed,
];

#[test]
fn the_list_of_codes_is_every_code_the_protocol_decodes() {
    let decoded: Vec<ErrorCode> = (0..64)
        .filter_map(|value| ErrorCode::try_from(value).ok())
        .collect();
    assert_eq!(decoded, CODES);
}

#[tokio::test]
async fn every_refusal_code_leaves_the_kept_list_as_the_floor_of_the_next_list() {
    for code in CODES {
        let mut bench = Bench::with_second().await;
        bench.node.script(&[refusal(code)]);
        let ended = bench.run(Op::Linking).await;
        // `STALE` and `CONFLICT` are answered by a re-sign when a newer list
        // shows; here none does, so each ends on its own variant.
        let ended_as_expected = if code == ErrorCode::Stale {
            matches!(ended, Err(OwnListError::StaleNotConfirmed))
        } else if code == ErrorCode::Conflict {
            matches!(ended, Err(OwnListError::ConflictNotResolved))
        } else {
            is_directory_refusal(&ended, code)
        };
        assert!(
            ended_as_expected,
            "{code:?} ends as its own refusal: {:?}",
            ended.as_ref().err()
        );
        let refused = bench.kept_version();
        bench.node.script(&[]);

        bench.run(Op::Reconcile).await.unwrap();

        let versions = bench.published_versions();
        assert_eq!(versions, [2, refused, refused + 1], "after {code:?}");
    }
}

#[tokio::test]
async fn a_kept_list_that_never_left_is_not_signed_again_at_its_version_after_a_reopen() {
    for op in OPS {
        let mut bench = Bench::with_second().await;
        bench.node.script(&[Publish::Hang { stored: false }]);
        bench.abandon_at_request(op, 2).await;
        let kept = bench.kept_version();

        let mut bench = bench.restart();

        assert_eq!(
            bench.kept_version(),
            kept,
            "{op:?}: the keep survives the reopen"
        );
        bench.node.script(&[]);
        if op != Op::RevokeOwn {
            bench.run(Op::Reconcile).await.unwrap();
            let versions = bench.published_versions();
            assert_eq!(versions, [2, kept, kept + 1], "after {op:?} was abandoned");
        }
    }
}

#[tokio::test]
async fn a_served_list_older_than_the_kept_list_does_not_lower_the_floor() {
    for op in OPS {
        let mut bench = Bench::with_second().await;
        bench.link(new_key()).await.unwrap();
        let kept = bench.kept_version();
        assert_eq!(kept, 3);
        bench.node.serve(bench.first.clone());

        bench.run(op).await.unwrap();

        let versions = bench.published_versions();
        assert_eq!(versions.last(), Some(&(kept + 1)), "{op:?}: {versions:?}");
    }
}

#[tokio::test]
async fn an_equal_version_with_other_bytes_is_joined_and_signed_above() {
    for op in OPS {
        let mut bench = Bench::with_second().await;
        let sibling_key = new_key();
        let sibling = bench.sibling(2, &[sibling_key]);
        assert_ne!(sibling, bench.kept_bytes());
        bench.node.serve(sibling);

        bench.run(op).await.unwrap();

        let published = bench.node.published();
        let last = published.last().unwrap().clone();
        let signed = bench.verified(last);
        assert_eq!(signed.version(), 3, "{op:?}");
        assert!(
            signed.devices().status(&sibling_key).is_some(),
            "{op:?}: the sibling's device stays listed"
        );
    }
}

#[tokio::test]
async fn a_key_the_list_does_not_hold_is_refused_before_anything_is_signed() {
    let mut bench = Bench::with_second().await;
    bench.second = Some(new_key());

    let refused = bench.run(Op::RevokeDevice).await;

    assert!(
        matches!(
            refused,
            Err(OwnListError::Signing(CoreError::Record(
                RecordError::UnknownDevice
            )))
        ),
        "a key in no list cannot be revoked: {:?}",
        refused.as_ref().err()
    );
    assert_eq!(bench.published_versions(), [2], "nothing was signed for it");
}
