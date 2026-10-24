// SPDX-License-Identifier: AGPL-3.0-only
//! Signing domains of the mailbox protocol `/pigeon/mailbox/1` (ADR 0021 §2.10,
//! ADR 0001 §2.3 \[A21\]). `pigeon-crypto` puts them in front of the bytes a
//! mailbox key, a write key or a device authentication key signs; the registry
//! in `signing_domains.rs` checks the strings.

/// Signing domain of the registration record, signed by the mailbox key `MK`
/// (ADR 0021 §2.3; ADR 0001 \[A21\]).
pub const MAILBOX_KEYS_DOMAIN: &[u8] = b"pigeon.mailbox-keys.v1";

/// Signing domain of the read proof of `Get`, signed by the mailbox key `MK`
/// over a mailbox read challenge (ADR 0021 §2.4; ADR 0001 \[A21\]).
pub const MAILBOX_READ_DOMAIN: &[u8] = b"pigeon.mailbox-read.v1";

/// Signing domain of the write proof of `Put`, signed by the mailbox write key
/// `WK` (ADR 0021 §2.5; ADR 0001 \[A21\]).
pub const MAILBOX_PUT_DOMAIN: &[u8] = b"pigeon.mailbox-put.v1";

/// Signing domain of the intro-queue read proof of `ReadIntro`, signed by the
/// device authentication key (ADR 0021 §2.7; ADR 0001 \[A21\]).
pub const INTRO_READ_DOMAIN: &[u8] = b"pigeon.intro-read.v1";
