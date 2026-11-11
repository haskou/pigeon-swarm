// SPDX-License-Identifier: AGPL-3.0-only
//! `ProfileInbox::open_or_link` takes no linking state: a fresh
//! `ExistingDevice` cannot be passed to it (rule A1, card PS-730).
use pigeon_sdk::{DeviceAccount, linking::ExistingDevice, profile::ProfileInbox};

async fn probe(
    inbox: &mut ProfileInbox<'_>,
    device: &mut ExistingDevice,
    account: &DeviceAccount,
    blob: &[u8],
) {
    let _ = inbox.open_or_link(device, account, blob).await;
}

fn main() {}
