// SPDX-License-Identifier: AGPL-3.0-only
// A key newtype of the adapter has no public method that hands out the
// libsignal value: neither a conversion out nor the adapter's own converter.
fn exits(key: pigeon_keys::curve::CurvePublicKey) {
    let _ = key.into_libsignal();
    let _ = key.to_libsignal_key();
}

fn main() {
    let _ = exits;
}
