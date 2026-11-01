// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::UnlockedKind;

fn forge(token: UnlockedKind) {
    // The field is private (PS-247): outside `pigeon-crypto` no struct
    // expression builds a token, not even one copied from another token.
    let _ = UnlockedKind { ..token };
}

fn main() {
    let _ = forge;
}
