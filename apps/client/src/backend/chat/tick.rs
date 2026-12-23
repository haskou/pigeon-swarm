// SPDX-License-Identifier: AGPL-3.0-only
//! The three ticks of the chat runtime, each a task of its own so that the work
//! of one never delays the other.
//!
//! - [`rotations`]: the rotation rounds that are due (rule 35), scheduled by
//!   deadline: the time a round takes does not move the next one.
//! - [`retries`]: a new confirm of every contact whose senders could not be
//!   confirmed yet, what waits for one contact sent again, and the state of
//!   every own message that can still change read again. The confirms take a
//!   dial timeout per contact node, so it is unbounded in the number of
//!   contacts. The first one runs at once: what an earlier run left goes out.
//! - [`renewals`]: the renewal of the own username when it is due, at once
//!   after the open and then once a day. An entry of a username expires 90 days
//!   after it was signed, so an app that was closed for longer publishes it
//!   again at its next open.
//!
//! Each call queues behind a running read of the inbox, at most one receive
//! window. They stop when the account is gone (device removed or closed), not
//! when the inbox loop alone ends; the quit aborts them.

use std::time::Duration;

use pigeon_sdk::messenger::ROTATION_TICK;
use pigeon_sdk::{Handle, NetworkId, NodeRoles};
use tokio::time::{Instant, Interval, MissedTickBehavior};

use super::account::Account;
use super::calls::confirm_again;
use super::delivery::follow_rows;
use super::retry::resend_waiting;
use super::session::SharedState;
use super::username;

/// The period of the rotations and the retries: the one of the account library.
pub(super) const PERIOD: Duration = ROTATION_TICK;

/// A tick that fires every `period`, the first one at `first`. A tick
/// that comes late delays the next one instead of firing at once: no burst.
fn every(period: Duration, first: Instant) -> Interval {
    let mut ticks = tokio::time::interval_at(first, period);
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
    let mut ticks = every(period, Instant::now() + period);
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
    let mut ticks = every(PERIOD, Instant::now());
    loop {
        ticks.tick().await;
        if shared.borrow().ticks_over() {
            return;
        }
        confirm_again(&shared, &handle).await;
        resend_waiting(&shared).await;
        follow_rows(&shared, &handle).await;
    }
}

/// Renews the own username when it is due, at once and then every `period`,
/// until the account is gone (device removed or closed) or the quit aborts the
/// task.
pub(super) async fn renewals<A: Account>(
    shared: SharedState<A>,
    account: A,
    network: NetworkId,
    roles: NodeRoles,
    period: Duration,
) {
    let mut ticks = every(period, Instant::now() + period);
    loop {
        if shared.borrow().ticks_over() {
            return;
        }
        // A renewal that did not finish leaves its state for the next tick.
        username::renew(&shared, &account, &network, &roles).await;
        ticks.tick().await;
    }
}
