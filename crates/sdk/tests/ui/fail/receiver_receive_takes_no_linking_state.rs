// SPDX-License-Identifier: AGPL-3.0-only
//! `Receiver::receive` takes no linking state: a fresh `ExistingDevice` cannot
//! be passed to it (rule A1, card PS-730).
use std::time::Duration;

use pigeon_sdk::{
    Receiver,
    linking::ExistingDevice,
    port::{IntroNode, OwnMailboxNode},
};

async fn probe<N: OwnMailboxNode, I: IntroNode>(
    receiver: &mut Receiver<'_, N, I>,
    device: &mut ExistingDevice,
) {
    let _ = receiver
        .receive(Duration::from_secs(1), Duration::from_secs(1), device)
        .await;
}

fn main() {}
