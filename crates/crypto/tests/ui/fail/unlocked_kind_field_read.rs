// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::UnlockedKind;

fn peek(token: UnlockedKind) {
    // The field is private (PS-247): only `UnlockedKind::id` reads the kind.
    let _ = token.kind;
}

fn main() {
    let _ = peek;
}
