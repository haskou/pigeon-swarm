// SPDX-License-Identifier: AGPL-3.0-only
//! The wait before the next attempt of one source, on its own: asserted directly with a bounded
//! wait, so a `retry_due` that returns too early or never fails the test and does not spin the
//! receiver. The receiver around it is proved in `receiver/tests/notice.rs`.

use std::time::Duration;

use pigeon_crypto::clock::timeout;
use pigeon_platform::timer::TokioTimer;

use super::Source;

const SECOND: Duration = Duration::from_secs(1);

#[tokio::test(start_paused = true)]
async fn a_due_retry_ends_its_wait_at_its_pause_clears_the_sleep_and_not_before() {
    let mut source = Source::new();
    source.arm(&TokioTimer, SECOND);
    assert!(
        source.retry.is_some(),
        "a source that is down arms its wait"
    );

    let early = timeout(&TokioTimer, Duration::from_millis(900), source.retry_due()).await;
    assert!(early.is_err(), "the wait does not end at 900 ms of 1 s");
    assert!(
        source.retry.is_some(),
        "a wait that was cut keeps its sleep"
    );

    let due = timeout(&TokioTimer, Duration::from_millis(200), source.retry_due()).await;
    assert!(due.is_ok(), "the wait ends at 1 s");
    assert!(
        source.retry.is_none(),
        "the finished sleep is dropped, so no later poll resumes it"
    );
}

#[tokio::test(start_paused = true)]
async fn a_source_with_no_wait_armed_never_ends_it() {
    let mut source = Source::new();

    let waited = timeout(&TokioTimer, Duration::from_secs(3600), source.retry_due()).await;

    assert!(
        waited.is_err(),
        "no attempt is due for a source with no wait"
    );
}
