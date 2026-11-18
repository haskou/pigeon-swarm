// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the challenge nonce file of the node (ADR 0013 row 12) is no
//! draw site since PS-774: it takes its bytes from `pigeon-crypto` and names no
//! generator, so the rule has nothing to report here.

pub fn fill(bytes: &mut [u8; 32]) {
    *bytes = [7; 32];
}
