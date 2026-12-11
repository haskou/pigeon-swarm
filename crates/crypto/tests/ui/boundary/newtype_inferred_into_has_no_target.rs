// SPDX-License-Identifier: AGPL-3.0-only
// An inferred `.into()` of a key newtype names no target type, so no
// conversion into a libsignal type can be picked by inference.
fn inferred(key: pigeon_keys::curve::CurvePublicKey) {
    let raw = key.into();
    let _ = raw;
}

fn main() {
    let _ = inferred;
}
