// SPDX-License-Identifier: AGPL-3.0-only
//! The device key signs fields of a caller's choice only inside `pigeon-crypto` (ADR 0028 section
//! 2.5.5): its `sign` is crate-private there (E0624), so `pigeon-libp2p-client` signs only through the
//! typed statements of `pigeon-crypto`.
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_proto::session_binding::SESSION_BINDING_DOMAIN;

fn sign_any_fields(key: &DeviceAuthKey) {
    let _ = key.sign(SESSION_BINDING_DOMAIN, b"any fields");
}

fn main() {
    let _ = sign_any_fields;
}
