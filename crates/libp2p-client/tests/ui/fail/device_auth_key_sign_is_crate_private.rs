// SPDX-License-Identifier: AGPL-3.0-only
//! The device key signs raw bytes only inside `pigeon-crypto` (ADR 0028 section 2.5.5): its
//! `sign` is crate-private there (E0624), so `pigeon-libp2p-client` signs only through the typed statements
//! of `pigeon-crypto`.
use pigeon_crypto::device_auth::DeviceAuthKey;

fn sign_raw_bytes(key: &DeviceAuthKey) {
    let _ = key.sign(b"any bytes");
}

fn main() {
    let _ = sign_raw_bytes;
}
