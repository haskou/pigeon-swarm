// SPDX-License-Identifier: AGPL-3.0-only
//! A backend has no default: there is no backend without a keyed connection
//! that went through the opener.
use pigeon_sqlcipher::SqlCipherBackend;

fn probe() -> SqlCipherBackend {
    <SqlCipherBackend as Default>::default()
}

fn main() {}
