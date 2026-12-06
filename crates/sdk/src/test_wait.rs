// SPDX-License-Identifier: AGPL-3.0-only
//! The one bounded wait of the tests that poll a condition: a failing test ends at its deadline, it
//! never hangs.

use std::time::Duration;

use pigeon_crypto::clock::{Timer as _, timeout};
use pigeon_platform::timer::TokioTimer;

/// Polls `condition` every millisecond of the clock the runtime runs on until it holds; ends the
/// test when `deadline` passes first.
pub(crate) async fn until(deadline: Duration, mut condition: impl FnMut() -> bool) {
    timeout(&TokioTimer, deadline, async {
        while !condition() {
            TokioTimer.sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the condition held before the deadline");
}
