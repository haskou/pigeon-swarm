// SPDX-License-Identifier: AGPL-3.0-only
//! The tick of the chat runtime: every `ROTATION_TICK` of the library, the
//! rotation rounds that are due (rule 35), a new confirm of every contact
//! whose senders could not be confirmed yet, the copies of the sends that
//! wait and of the contacts written to since the last tick sent again (a
//! send asks for no resend itself), and the state of every send of this run
//! that is not final read again.
//!
//! Each call queues behind a running read of the inbox, at most one receive
//! window. The quit stops the tick by aborting its task.

use pigeon_sdk::messenger::ROTATION_TICK;
use pigeon_sdk::{Handle, NetworkId, NodeRoles};

use super::calls::confirm_again;
use super::session::SharedState;
use super::talk::{follow_sends, resend_waiting};

/// Runs the tick until the quit aborts the task.
pub(super) async fn run(shared: SharedState, handle: Handle, network: NetworkId, roles: NodeRoles) {
    loop {
        tokio::time::sleep(ROTATION_TICK).await;
        // A round that fails leaves its state for the next tick.
        let _ = handle.run_due_rotations(&network, &roles).await;
        confirm_again(&shared, &handle).await;
        resend_waiting(&shared, &handle).await;
        follow_sends(&shared, &handle).await;
    }
}
