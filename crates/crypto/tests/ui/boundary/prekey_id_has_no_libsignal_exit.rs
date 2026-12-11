// SPDX-License-Identifier: AGPL-3.0-only
// The id newtypes of the adapter keep their libsignal converter private.
fn exits(id: pigeon_keys::ids::SignedPrekeyId) {
    let _ = id.to_libsignal();
}

fn main() {
    let _ = exits;
}
