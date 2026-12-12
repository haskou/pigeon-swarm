// SPDX-License-Identifier: AGPL-3.0-only
// The post-quantum ratchet state of `spqr`, which only libsignal drives.
fn state() -> usize {
    spqr::empty_state().len()
}

fn main() {
    let _ = state();
}
