// SPDX-License-Identifier: AGPL-3.0-only
// The field of a key newtype of the adapter is private: no caller reaches the
// libsignal value inside.
fn inner(key: &pigeon_keys::curve::CurvePublicKey) {
    let _ = &key.0;
}

fn main() {
    let _ = inner;
}
