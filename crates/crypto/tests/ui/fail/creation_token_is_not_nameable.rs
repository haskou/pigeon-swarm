// SPDX-License-Identifier: AGPL-3.0-only
// PS-758: the creation flow's capability token is `pub(crate)`; a dependent
// crate cannot name it, so it cannot ask for one.
use pigeon_crypto::creation::Token;

fn take(_token: Token) {}

fn main() {
    let _ = take;
}
