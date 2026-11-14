// SPDX-License-Identifier: AGPL-3.0-only
//! `Receiver::poll` takes no linking state: a fresh `ExistingDevice` cannot be
//! passed to it (rule A1, card PS-730).
use pigeon_sdk::{
    Receiver,
    linking::ExistingDevice,
    port::{IntroNode, OwnMailboxNode},
};

async fn probe<N: OwnMailboxNode, I: IntroNode>(
    receiver: &mut Receiver<'_, N, I>,
    device: &mut ExistingDevice,
) {
    let _ = receiver.poll(device).await;
}

fn main() {}
