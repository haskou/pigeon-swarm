// SPDX-License-Identifier: AGPL-3.0-only
//! A backend exists only as the result of `connect`: its fields are private,
//! so no caller assembles one around a connection of its own.
use pigeon_sqlcipher::SqlCipherBackend;

fn probe() -> SqlCipherBackend {
    SqlCipherBackend {}
}

fn main() {}
