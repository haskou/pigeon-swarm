// SPDX-License-Identifier: AGPL-3.0-only
//! The three ticks of the chat runtime, each a task of its own so that the work
//! of one never delays the other.
//!
//! - [`rotations`]: the rotation rounds that are due (rule 35), scheduled by
//!   deadline: the time a round takes does not move the next one. After each
//!   round the UI is told why the removal of a device is not finished.
//! - [`retries`]: a new confirm of one contact whose senders could not be
//!   confirmed yet, in turn ([`NewTries`]), what waits for one contact sent
//!   again, and the state of every own message that can still change read again.
//!   A confirm names the contact to its nodes and holds the library while they
//!   are silent, so each contact waits longer after each failure, and all the
//!   confirms rest after one that took long. The first tick comes at once: what
//!   an earlier run left goes out.
//! - [`renewals`]: the renewal of the own username when it is due, at once
//!   after the open and then once a day. An entry of a username expires 90 days
//!   after it was signed, so an app that was closed for longer publishes it
//!   again at its next open.
//!
//! Each call that is no read of the profile queues behind the one that the library
//! runs. A read of the inbox loop holds it for one receive window at most. The read
//! before a resend has no such limit: a rotation or a renewal waits until that read
//! ends by itself or a command of the person ends it. The ticks stop when the
//! account is gone (device removed or closed), not when the inbox loop alone ends;
//! the quit aborts them.

use std::time::Duration;

use pigeon_sdk::messenger::ROTATION_TICK;
use pigeon_sdk::{Handle, NetworkId, NodeRoles};
use tokio::time::{Instant, Interval, MissedTickBehavior};

use super::account::Account;
use super::calls::{NewTries, confirm_senders};
use super::delivery::follow_rows;
use super::devices::tell_waits;
use super::retry::resend_waiting;
use super::session::SharedState;
use super::username;

/// The period of the rotations and the retries: the one of the account library.
pub(super) const PERIOD: Duration = ROTATION_TICK;

/// A tick that fires every `period`, the first one at `first`. A tick whose
/// time passed while the work of the last one ran fires at once, and the next
/// one comes a whole `period` after it: the ticks that were missed make no
/// burst.
pub(super) fn every(period: Duration, first: Instant) -> Interval {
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
        tell_waits(&shared, &account).await;
    }
}

/// Runs the retries every [`PERIOD`] until the account is gone (device
/// removed or closed) or the quit aborts the task.
pub(super) async fn retries(shared: SharedState, handle: Handle) {
    let mut ticks = every(PERIOD, Instant::now());
    let mut confirms = NewTries::default();
    loop {
        ticks.tick().await;
        if shared.borrow().ticks_over() {
            return;
        }
        let ask = async |contact| confirm_senders(&handle, contact).await;
        confirms.next(&shared, ask).await;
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
