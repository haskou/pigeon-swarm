// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::creation::PendingSeed;

// ADR 0001 section 2.5 test (d): the `&str` borrows the zeroizing buffer only
// for the call; `R` cannot borrow it, so the text cannot be kept.
fn keep(pending: &mut PendingSeed) {
    let _ = pending.expose_for_display(|text| text);
}

fn main() {
    let _ = keep;
}
