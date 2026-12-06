// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the device-key method entries in `clippy.toml`: `DeviceState::auth_key`,
//! the one source of the device key of a profile, and `DeviceAuthKey::sign`, which signs any bytes.
//!
//! Each function below reaches an entry through one of the ways a ban could be walked around: a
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
use pigeon_store::device_state::DeviceState as RenamedState;

type KeyAlias = DeviceAuthKey;
type StateAlias = DeviceState;

/// The glob imports of the modules of the two types.
mod glob {
    use pigeon_crypto::device_auth::*;
    use pigeon_store::device_state::*;

    pub fn reads(state: &DeviceState) {
        let _ = state.auth_key();
    }

    pub fn signs(key: &DeviceAuthKey) {
        let _ = key.sign(b"any bytes");
    }
}

/// `DeviceState::auth_key` in the ways a call can be written.
fn auth_key(state: &DeviceState) {
    let _ = state.auth_key();
}

fn auth_key_by_path(state: &DeviceState) {
    let _ = DeviceState::auth_key(state);
}

fn auth_key_fully_qualified(state: &DeviceState) {
    let _ = pigeon_store::device_state::DeviceState::auth_key(state);
}

fn auth_key_by_the_type_form(state: &DeviceState) {
    let _ = <DeviceState>::auth_key(state);
}

fn auth_key_renamed(state: &RenamedState) {
    let _ = RenamedState::auth_key(state);
}

fn auth_key_aliased(state: &StateAlias) {
    let _ = StateAlias::auth_key(state);
}

fn auth_key_as_a_value() {
    let _value = DeviceState::auth_key;
}

fn auth_key_in_a_closure(state: &DeviceState) {
    let _ = (|held: &DeviceState| held.auth_key().public_key())(state);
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
        (
            auth_key,
            auth_key_by_path,
            auth_key_fully_qualified,
            auth_key_by_the_type_form,
            auth_key_renamed,
            auth_key_aliased,
            auth_key_as_a_value,
            auth_key_in_a_closure,
            glob::reads,
        ),
        (
            sign,
            sign_by_path,
            sign_fully_qualified,
            sign_by_the_type_form,
            sign_renamed,
            sign_aliased,
            sign_as_a_value,
            sign_in_a_closure,
            glob::signs,
        ),
        inferred,
    );
}
