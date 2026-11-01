// SPDX-License-Identifier: AGPL-3.0-only
//! Code the digest of the pinned function never read: a file loaded from inside its body.

/// The value the pinned function builds its hasher from.
pub const LOADED: u32 = 1;
