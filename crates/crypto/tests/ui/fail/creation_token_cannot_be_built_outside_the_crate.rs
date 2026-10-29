// SPDX-License-Identifier: AGPL-3.0-only
// PS-758: nor can a dependent crate build one with a struct literal (the type is
// not nameable, and its only field is private).
fn make() {
    let _ = pigeon_crypto::creation::Token {
        _creation_flow_only: (),
    };
}

fn main() {
    let _ = make;
}
