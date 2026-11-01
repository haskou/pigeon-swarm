// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::local_protection::UnlockedKind;

fn main() {
    // An `UnlockedKind` comes only from a verified unlock (PS-247): there is
    // no conversion from a raw kind byte.
    let _ = UnlockedKind::from(0x01_u8);
    let _: UnlockedKind = 0x01_u8.into();
}
