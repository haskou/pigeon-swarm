// SPDX-License-Identifier: AGPL-3.0-only
//! The length of an `AccountId`, which the key adapter of `pigeon-crypto` and
//! the account module of that crate both need (spec section 3.13.7).

/// Length of an `AccountId` in bytes: a full SHA-256 output, never truncated.
pub const ACCOUNT_ID_LEN: usize = 32;
