// SPDX-License-Identifier: AGPL-3.0-only
//! The `pigeon-node` of the randomness fixture. The node has no draw row (its challenge nonce draws
//! through `pigeon-crypto`), so no generator and no generator implementation is approved here, whatever
//! file or function path it uses.

pub mod nonce_source;
pub mod random;
