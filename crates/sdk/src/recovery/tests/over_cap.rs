// SPDX-License-Identifier: AGPL-3.0-only
//! The cap on the one-time prekeys of a recovery activation (spec section 4.5,
//! ADR 0014 section 2.8): a batch above it is refused by the room check that
//! `register` makes through `to_publish`, before the node is reached and before
//! a profile is kept, and a batch at the cap passes the check and reaches the
//! node. The same holds for `finish`, which checks before its first request
//! signs a list. Real Argon2id
//! and a real `SQLCipher` file; only the transport is a double.

use pigeon_crypto::prekeys::MAX_HELD_ONE_TIME_PREKEYS;
use pigeon_store::error::{PrekeyError, StoreError};

use super::{
    leftover::{PASSWORD, list_with, other_key, own_key, recovery_profile},
    *,
};
use crate::error::StoreCause;
use crate::{
    profile::{Profile, environment::ProfileEnvironment},
    recovery::{
        Finish, GateResult,
        publication::{ToPublish, to_publish},
    },
};

#[tokio::test]
async fn an_over_cap_batch_through_activate_is_refused_before_any_connection_and_keeps_no_profile()
{
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let node = OneNode::unreachable();

    let activated = candidate()
        .await
        .activate(
            &node,
            &path,
            PASSWORD,
            MAX_HELD_ONE_TIME_PREKEYS + 1,
            &TestClock,
        )
        .await;

    assert!(matches!(
        activated,
        Err(RecoveryError::Sdk(SdkError::Store(StoreCause(
            StoreError::Prekey(PrekeyError::HeldPrekeysOverCap)
        ))))
    ));
    assert_eq!(node.connections(), 0);
    assert!(!path.exists(), "no database");
    assert!(!sibling(&path, KEY_FILE).exists(), "no key file");
}

#[tokio::test]
async fn the_largest_batch_through_activate_passes_the_room_check_and_reaches_the_node() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("profile.db");
    let node = OneNode::unreachable();

    let activated = candidate()
        .await
        .activate(
            &node,
            &path,
            PASSWORD,
            MAX_HELD_ONE_TIME_PREKEYS,
            &TestClock,
        )
        .await;

    assert!(matches!(
        activated,
        Err(RecoveryError::Sdk(SdkError::Transport(_)))
    ));
    assert_eq!(node.connections(), 1);
    assert!(
        !path.exists(),
        "no list left, so the new profile is removed"
    );
}

/// The profile of a recovery whose first list was kept with the unconfirmed
/// mark and whose bundle step has not started: what a recovery that stopped
/// after its list left the device keeps.
fn kept_with_an_unconfirmed_list(directory: &tempfile::TempDir) -> std::path::PathBuf {
    let (path, profile) = recovery_profile(directory);
    let (identity_doc, _) = records(SEED, 1, &[1]);
    let list = list_with(2, &[(1, other_key()), (2, own_key(&profile))]);
    profile
        .keep_first_unconfirmed_records(
            &account_of(SEED).account_id().unwrap(),
            &identity_doc,
            &list,
        )
        .unwrap();
    path
}

/// Whether the profile at `path` is still there with its unconfirmed mark.
fn still_marked(path: &std::path::Path) -> bool {
    let seed = crate::test_support::seed::from_provisioning(SEED.as_bytes()).unwrap();
    Profile::open_unconfirmed_with_seed(path, PASSWORD, &seed, &ProfileEnvironment::for_open())
        .unwrap()
        .listing_unconfirmed()
        .unwrap()
}

/// The node has no answer, so any request it gets is a transport error: an
/// error that is not [`TransportError::UnexpectedResponse`] means none was sent.
async fn finish_with(
    path: &std::path::Path,
    node: &OneNode,
    one_time_prekeys: usize,
) -> Result<Finish, RecoveryError> {
    candidate()
        .await
        .finish(
            node,
            path,
            PASSWORD,
            GateResult::PasswordVerified,
            one_time_prekeys,
            &TestClock,
        )
        .await
}

#[tokio::test]
async fn an_over_cap_batch_through_finish_is_refused_before_any_list_leaves_and_keeps_the_profile()
{
    let directory = tempfile::tempdir().unwrap();
    let path = kept_with_an_unconfirmed_list(&directory);
    let node = OneNode::answering(vec![]);

    let finished = finish_with(&path, &node, MAX_HELD_ONE_TIME_PREKEYS + 1).await;

    assert!(matches!(
        finished,
        Err(RecoveryError::Sdk(SdkError::Store(StoreCause(
            StoreError::Prekey(PrekeyError::HeldPrekeysOverCap)
        ))))
    ));
    assert!(still_marked(&path), "the profile and its mark are kept");
}

#[tokio::test]
async fn the_largest_batch_through_finish_passes_the_room_check_and_reaches_the_node() {
    let directory = tempfile::tempdir().unwrap();
    let path = kept_with_an_unconfirmed_list(&directory);
    let node = OneNode::answering(vec![]);

    let finished = finish_with(&path, &node, MAX_HELD_ONE_TIME_PREKEYS).await;

    assert!(matches!(
        finished,
        Err(RecoveryError::Sdk(SdkError::Transport(
            TransportError::UnexpectedResponse
        )))
    ));
    assert!(still_marked(&path), "the profile and its mark are kept");
}

/// `resume` reads `to_publish` before it confirms the listing or connects, so
/// what this refuses, `resume` refuses with nothing changed.
#[test]
fn a_fresh_profile_refuses_a_batch_over_the_cap_and_takes_one_at_the_cap() {
    let directory = tempfile::tempdir().unwrap();
    let (_path, profile) = recovery_profile(&directory);

    let over = to_publish(&profile, MAX_HELD_ONE_TIME_PREKEYS + 1);
    let at_cap = to_publish(&profile, MAX_HELD_ONE_TIME_PREKEYS);

    assert!(matches!(
        over,
        Err(RecoveryError::Sdk(SdkError::Store(StoreCause(
            StoreError::Prekey(PrekeyError::HeldPrekeysOverCap)
        ))))
    ));
    assert!(matches!(at_cap, Ok(ToPublish::Fresh(_))));
}
