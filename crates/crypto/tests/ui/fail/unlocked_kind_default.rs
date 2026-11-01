// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::UnlockedKind;

fn main() {
    // No default kind (PS-247): only a verified unlock makes one.
    let _ = UnlockedKind::default();
}
