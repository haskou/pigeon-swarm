// SPDX-License-Identifier: AGPL-3.0-only
//! Another member that uses only the safe API.

pub fn twice() -> usize {
    pigeon_crypto::fingerprint() * 2
}
