// SPDX-License-Identifier: AGPL-3.0-only
//! Signing domains of the mailbox protocol `/pigeon/mailbox/1` (ADR 0021 §2.10,
//! ADR 0001 §2.3 \[A21\]). `pigeon-crypto` puts them in front of the bytes a
//! mailbox key signs; the registry in `signing_domains.rs` checks the strings.

/// Signing domain of the registration record, signed by the mailbox key `MK`
/// (ADR 0021 §2.3; ADR 0001 \[A21\]).
pub const MAILBOX_KEYS_DOMAIN: &[u8] = b"pigeon.mailbox-keys.v1";
