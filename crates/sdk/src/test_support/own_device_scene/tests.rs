// SPDX-License-Identifier: AGPL-3.0-only
//! The end of a scene: a test that fails with an account still open ends as a failed test, never
//! by a signal of the exit cleanup of the C libraries (ADR 0028 section 2.9, "Shutdown and drop
//! order"). The end of a process is seen from outside only, so the failing test runs in a child.

use std::{
    future::Future as _,
    pin::pin,
    task::{Context, Poll, Waker},
};

use pigeon_core::history::retention::RetentionSetting;
use pigeon_test_support::child_test::child_test_command;

use super::OwnDeviceScene;
use crate::handle::{Handle, HandleError};

/// Set only in the children of the parent test below.
const CHILD_VARIABLE: &str = "PIGEON_OWN_DEVICE_SCENE_CHILD";

const CHILD: &str = "test_support::own_device_scene::tests::failing_child";

/// The message of the failure in the child.
const FAILURE: &str = "the child fails with its accounts open and a write under way";

/// The accounts a child holds open: the owner thread of each is one more that the exit can meet.
const ACCOUNTS: usize = 5;

/// The writes queued on each account when the child fails.
const WRITES: usize = 8;

/// The rounds of writes a child queues until one still waits: a busy machine can end a whole round
/// before the child looks at it.
const ROUNDS: usize = 100;

/// The children started one after another.
const RUNS: usize = 12;

/// The exit code of a test harness whose test failed.
const FAILED: i32 = 101;

/// The child side: fails while every account it opened is held and has writes queued.
#[test]
fn failing_child() {
    if std::env::var_os(CHILD_VARIABLE).is_none() {
        return;
    }
    let scenes: Vec<_> = (0..ACCOUNTS)
        .map(|_| {
            let folder = tempfile::tempdir().unwrap();
            (OwnDeviceScene::create(folder.path()), folder)
        })
        .collect();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut handles: Vec<Handle> = Vec::new();
        for (scene, _folder) in &scenes {
            handles.push(scene.open().await.unwrap());
        }
        for _ in 0..ROUNDS {
            let mut writes: Vec<_> = handles
                .iter()
                .flat_map(|handle| {
                    (0..WRITES).map(|_| {
                        handle.set_history_retention(Some(RetentionSetting::new(1_000).unwrap()))
                    })
                })
                .collect();
            let last = writes.pop().unwrap();
            let polled = pin!(last).poll(&mut Context::from_waker(Waker::noop()));
            assert!(!matches!(polled, Poll::Pending), "{FAILURE}");
        }
        panic!("every write of {ROUNDS} rounds had ended");
    });
}

#[test]
fn a_test_that_fails_with_open_accounts_ends_as_a_failed_test_and_by_no_signal() {
    let mut ends = Vec::new();
    for _ in 0..RUNS {
        let output = child_test_command(CHILD)
            .env(CHILD_VARIABLE, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(FAILURE), "{stderr}");
        ends.push(output.status);
    }
    let other: Vec<_> = ends
        .iter()
        .filter(|status| status.code() != Some(FAILED))
        .collect();
    assert!(other.is_empty(), "{} of {RUNS}: {other:?}", other.len());
}

#[tokio::test]
async fn the_drop_of_a_scene_ends_an_account_that_is_still_held() {
    let folder = tempfile::tempdir().unwrap();
    let scene = OwnDeviceScene::create(folder.path());
    let handle = scene.open().await.unwrap();
    assert!(handle.history_retention().await.is_ok());

    drop(scene);

    let refused = handle.history_retention().await;
    assert!(matches!(refused, Err(HandleError::Closed)), "{refused:?}");
    let mut ended = pin!(handle.close());
    let polled = ended.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(polled, Poll::Ready(Ok(()))), "{polled:?}");
}
