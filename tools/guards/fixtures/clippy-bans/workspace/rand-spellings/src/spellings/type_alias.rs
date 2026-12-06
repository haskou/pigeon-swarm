// SPDX-License-Identifier: AGPL-3.0-only
//! A type alias names the type once, at the alias (E7); the later uses name no banned path.

type Entropy = rand09::rngs::OsRng;

pub fn f() {
    let _ = Entropy::default();
}
