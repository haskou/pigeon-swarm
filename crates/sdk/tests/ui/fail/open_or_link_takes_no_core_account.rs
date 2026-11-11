// SPDX-License-Identifier: AGPL-3.0-only
//! `ProfileInbox::open_or_link` takes the handle, not a core account (E0308).
//! The probe names a core account on purpose.
use pigeon_core::account::Account;
use pigeon_sdk::profile::ProfileInbox;

async fn probe(inbox: &mut ProfileInbox<'_>, account: &Account, blob: &[u8]) {
    let _ = inbox.open_or_link(account, blob).await;
}

fn main() {}
