// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a fixed window of whole seconds has passed since a start, for the
//! retired one-time keys and the silent bound of the static prekey rotation
//! (spec 3.2.1 row P4; ADR 0014 sections 2.6.1 and 2.9). The test is the one
//! of `pigeon-crypto`, which decides the rotation period and the grace of the
//! retired pair in milliseconds; here every argument is in Unix seconds. A
//! caller adds its own facts (a stamp of 0 is "not yet published", a time of 0
//! is "no time") and passes the window it names.

pub use pigeon_crypto::prekeys::window::window_has_passed;
