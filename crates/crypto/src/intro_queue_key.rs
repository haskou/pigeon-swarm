// SPDX-License-Identifier: AGPL-3.0-only
//! The key of a device's intro queue (ADR 0021 section 2.7, card PS-555).
//!
//! ```text
//! SHA-256("pigeon.intro-queue-key.v1" || account_id (32) || u8 device_id)
//! ```
//!
//! This is the one place that computes the key (ADR 0004: only `pigeon-crypto`
//! hashes; the node and `pigeon-proto` carry [`IntroQueueKey`] and never build
//! it). The same rule names the temporary intro queue of a linking device, with
//! the temporary `AccountId` and device id (ADR 0021 section 2.7, "Linking a
//! device"). The prefix is registered in ADR 0001 \[A21\] (25 bytes, hash prefix).
//!
//! The key is not a secret, but the account link is private: ADR 0021 section
//! 2.1 forbids writing it to a log line at info level or above. [`IntroQueueKey`]
//! has no `Display`, and its `Debug` shows only the first four bytes.

use pigeon_proto::mailbox_v1::IntroQueueKey;
use sha2::{Digest as _, Sha256};

use crate::account::ACCOUNT_ID_LEN;

/// Hash prefix of the intro queue key: 25 ASCII bytes, no NUL, no length prefix
/// (ADR 0021 section 2.7, ADR 0001 \[A21\]).
const INTRO_QUEUE_KEY_PREFIX: &[u8] = b"pigeon.intro-queue-key.v1";

const _: () = assert!(INTRO_QUEUE_KEY_PREFIX.len() == 25);

/// The intro queue key of (`account_id`, `device_id`), computed over the exact
/// bytes of ADR 0021 section 2.7: the prefix, the 32 account id bytes, and the
/// device id as one byte.
///
/// Every input has one encoding (a fixed 32-byte array and one byte), so one
/// pair has one key and no input can be re-framed. The device id is a plain
/// byte on purpose: the temporary identity of linking carries a device id that
/// no `DeviceList` has vouched for, so the range check of
/// [`crate::device::DeviceId`] is the caller's choice. The function cannot fail.
#[must_use]
pub fn intro_queue_key(account_id: &[u8; ACCOUNT_ID_LEN], device_id: u8) -> IntroQueueKey {
    #[cfg(feature = "test-support")]
    crate::work_count::record_hashed_bytes(INTRO_QUEUE_KEY_PREFIX.len() + account_id.len() + 1);
    let mut hasher = Sha256::new();
    hasher.update(INTRO_QUEUE_KEY_PREFIX);
    hasher.update(account_id);
    hasher.update([device_id]);
    IntroQueueKey::new(hasher.finalize().into())
}

#[cfg(test)]
mod tests;
