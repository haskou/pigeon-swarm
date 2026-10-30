// SPDX-License-Identifier: AGPL-3.0-only
//! `Receiver::poll` takes no linking state: a fresh `ExistingDevice` cannot be
//! passed to it (rule A1, card PS-730).
use pigeon_sdk::{Receiver, linking::ExistingDevice, port::OwnMailboxNode};

async fn probe<N: OwnMailboxNode>(receiver: &mut Receiver<N>, device: &mut ExistingDevice) {
    let _ = receiver.poll(device).await;
}

fn main() {}
