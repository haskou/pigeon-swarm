// SPDX-License-Identifier: AGPL-3.0-only
//! The two ticks of the chat runtime, each a task of its own so that the work
//! of one never delays the other.
//!
//! - [`rotations`]: the rotation rounds that are due (rule 35), scheduled by
//!   deadline: the time a round takes does not move the next one.
//! - [`retries`]: a new confirm of every contact whose senders could not be
//!   confirmed yet, the copies that wait sent again, and the state of every
//!   send of this run that is not final read again. It takes a dial timeout
//!   per contact node, so it is unbounded in the number of contacts.
//!
//! Each call queues behind a running read of the inbox, at most one receive
//! window. Both stop when the account is gone (device removed or closed), not
//! when the inbox loop alone ends; the quit aborts them.

use std::time::Duration;

use pigeon_sdk::messenger::ROTATION_TICK;
use pigeon_sdk::{Handle, NetworkId, NodeRoles};
use tokio::time::{Instant, Interval, MissedTickBehavior};

use super::account::Account;
use super::calls::confirm_again;
use super::session::SharedState;
use super::talk::{follow_sends, resend_waiting};

/// The period of both ticks: the one of the account library.
pub(super) const PERIOD: Duration = ROTATION_TICK;

/// A tick that fires every `period`, the first one a period from now. A tick
/// that comes late delays the next one instead of firing at once: no burst.
fn every(period: Duration) -> Interval {
    let mut ticks = tokio::time::interval_at(Instant::now() + period, period);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticks
}

/// Runs the due rotation rounds every `period` until the account is gone
/// (device removed or closed) or the quit aborts the task.
pub(super) async fn rotations<A: Account>(
    shared: SharedState<A>,
    account: A,
    network: NetworkId,
    roles: NodeRoles,
    period: Duration,
) {
    let mut ticks = every(period);
    loop {
        ticks.tick().await;
        if shared.borrow().ticks_over() {
            return;
        }
        // A round that fails leaves its state for the next tick.
        let _ = account.run_due_rotations(&network, &roles).await;
    }
}

/// Runs the retries every [`PERIOD`] until the account is gone (device
/// removed or closed) or the quit aborts the task.
pub(super) async fn retries(shared: SharedState, handle: Handle) {
    let mut ticks = every(PERIOD);
    loop {
        ticks.tick().await;
        if shared.borrow().ticks_over() {
            return;
        }
        confirm_again(&shared, &handle).await;
        resend_waiting(&shared, &handle).await;
        follow_sends(&shared, &handle).await;
    }
}
