// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::UnlockedKind;

fn peek(token: UnlockedKind) {
    // The fields are private (PS-247, PS-841): only `UnlockedKind::id` reads
    // the kind and only `UnlockedKind::names` compares the wraps.
    let _ = token.opened;
}

fn main() {
    let _ = peek;
}
