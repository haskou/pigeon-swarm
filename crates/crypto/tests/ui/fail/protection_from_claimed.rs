// SPDX-License-Identifier: AGPL-3.0-only
// The unauthenticated claim of a stored header never becomes a `Protection`.
use pigeon_crypto::local_protection::protection::{ClaimedProtection, Protection};

fn forge(claimed: ClaimedProtection) {
    let _ = Protection::from(claimed);
    let _: Protection = claimed.into();
}

fn main() {
    let _ = forge;
}
