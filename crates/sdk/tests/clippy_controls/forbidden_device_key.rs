// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the device-key method entry in `clippy.toml`: `DeviceAuthKey::sign`, which
//! signs any bytes.
//!
//! Each function below reaches the entry through one of the ways a ban could be walked around: a
//! call, the path, the fully qualified path, the `<T>::` form, a `use ... as` rename, a type alias,
//! a glob import, a function value, a closure, and a key that no line names.
//! `clippy_disallowed` runs clippy on this example and counts one error per use. The example is
//! never built into a product: it needs the `lint-negative-controls` feature.
//!
//! It lives under `tests/clippy_controls/` and Cargo registers it by path (`Cargo.toml`,
//! `tests/clippy_disallowed.rs`).

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::device_auth::DeviceAuthKey as RenamedKey;
use pigeon_store::device_state::DeviceState;

type KeyAlias = DeviceAuthKey;

/// The glob import of the module of the type.
mod glob {
    use pigeon_crypto::device_auth::*;

    pub fn signs(key: &DeviceAuthKey) {
        let _ = key.sign(b"any bytes");
    }
}

/// `DeviceAuthKey::sign` in the ways a call can be written.
fn sign(key: &DeviceAuthKey) {
    let _ = key.sign(b"any bytes");
}

fn sign_by_path(key: &DeviceAuthKey) {
    let _ = DeviceAuthKey::sign(key, b"any bytes");
}

fn sign_fully_qualified(key: &DeviceAuthKey) {
    let _ = pigeon_crypto::device_auth::DeviceAuthKey::sign(key, b"any bytes");
}

fn sign_by_the_type_form(key: &DeviceAuthKey) {
    let _ = <DeviceAuthKey>::sign(key, b"any bytes");
}

fn sign_renamed(key: &RenamedKey) {
    let _ = RenamedKey::sign(key, b"any bytes");
}

fn sign_aliased(key: &KeyAlias) {
    let _ = KeyAlias::sign(key, b"any bytes");
}

fn sign_as_a_value() {
    let _value = DeviceAuthKey::sign;
}

fn sign_in_a_closure(key: &DeviceAuthKey) {
    let _ = (|held: &DeviceAuthKey| held.sign(b"any bytes"))(key);
}

/// The inferred key: no line spells `DeviceAuthKey`, so both entries see it.
fn inferred(state: &DeviceState) {
    let _ = state.auth_key().sign(b"any bytes");
}

fn main() {
    let _ = (
        sign,
        sign_by_path,
        sign_fully_qualified,
        sign_by_the_type_form,
        sign_renamed,
        sign_aliased,
        sign_as_a_value,
        sign_in_a_closure,
        glob::signs,
        inferred,
    );
}
