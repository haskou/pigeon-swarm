// SPDX-License-Identifier: AGPL-3.0-only
//! Signing domains of the mailbox protocol `/pigeon/mailbox/1` (ADR 0021 §2.10,
//! ADR 0001 §2.3 \[A21\]) and of the subscribe of its two notify protocols
//! (ADR 0036 rule 3). `pigeon-crypto` puts them in front of the bytes a
//! mailbox key, a write key or a device authentication key signs; the type of a
//! domain names the key kind that signs it, and the registry in
//! `signing_domains` checks the strings.

use crate::signing_domain::{DeviceAuth, Identity, MailboxKey, MailboxWriteKey, SigningDomain};

/// Signing domain of the registration record, signed by the mailbox key `MK`
/// (ADR 0021 §2.3; ADR 0001 \[A21\]).
pub const MAILBOX_KEYS_DOMAIN: SigningDomain<MailboxKey> =
    SigningDomain::new(b"pigeon.mailbox-keys.v1");

/// Signing domain of the read proof of `Get`, signed by the mailbox key `MK`
/// over a mailbox read challenge (ADR 0021 §2.4; ADR 0001 \[A21\]).
pub const MAILBOX_READ_DOMAIN: SigningDomain<MailboxKey> =
    SigningDomain::new(b"pigeon.mailbox-read.v1");

/// Signing domain of the write proof of `Put`, signed by the mailbox write key
/// `WK` (ADR 0021 §2.5; ADR 0001 \[A21\]).
pub const MAILBOX_PUT_DOMAIN: SigningDomain<MailboxWriteKey> =
    SigningDomain::new(b"pigeon.mailbox-put.v1");

/// Signing domain of the intro-queue read proof of `ReadIntro`, signed by the
/// device authentication key (ADR 0021 §2.7; ADR 0001 \[A21\]).
pub const INTRO_READ_DOMAIN: SigningDomain<DeviceAuth> =
    SigningDomain::new(b"pigeon.intro-read.v1");

/// Signing domain of the linking bundle, signed by the temporary identity key
/// of a device-linking invitation (ADR 0025 §2.3; ADR 0001 \[A4\]). An
/// identity-key domain: that key also signs libsignal prekeys.
pub const LINKING_BUNDLE_DOMAIN: SigningDomain<Identity> =
    SigningDomain::new(b"pigeon.linking-bundle.v1");

/// Signing domain of the close proof of `CloseLinking`, signed by the
/// temporary device authentication key and bound to one node (ADR 0025
/// §2.6.5; ADR 0001 \[A4\]).
pub const LINKING_CLOSE_DOMAIN: SigningDomain<DeviceAuth> =
    SigningDomain::new(b"pigeon.linking-close.v1");

/// Signing domain of the confirm of `ConfirmLinkingIntro`, signed by the
/// temporary device authentication key and bound to one node (ADR 0025
/// §2.8.3; ADR 0001 \[A4\]). The signed fields are
/// [`node_bound_confirm_fields`](super::node_bound_confirm_fields).
pub const LINKING_CONFIRM_DOMAIN: SigningDomain<DeviceAuth> =
    SigningDomain::new(b"pigeon.linking-confirm.v1");

/// Signing domain of the confirm of `ConfirmMailbox`, signed by the mailbox
/// key `MK`. Self-certifying, not bound to a node (ADR 0021 §2.8, §2.11; ADR
/// 0001 \[A32\]). The signed fields are
/// [`mailbox_confirm_signed_fields`](super::mailbox_confirm_signed_fields).
pub const MAILBOX_CONFIRM_DOMAIN: SigningDomain<MailboxKey> =
    SigningDomain::new(b"pigeon.mailbox-confirm.v1");

/// Signing domain of the confirm of `ConfirmIntro`, signed by the device
/// authentication key and bound to one node (ADR 0021 §2.7, §2.11; ADR 0001
/// \[A32\]). The signed fields are
/// [`node_bound_confirm_fields`](super::node_bound_confirm_fields).
pub const INTRO_CONFIRM_DOMAIN: SigningDomain<DeviceAuth> =
    SigningDomain::new(b"pigeon.intro-confirm.v1");

/// Signing domain of the subscribe proof of `/pigeon/mailbox-notify/1`, signed
/// by the mailbox key `MK` over the nonce of one notify stream and bound to one
/// node (ADR 0036 rule 3; ADR 0001 §2.3.1). It differs from
/// `pigeon.mailbox-read.v1` at byte 15, so a read proof is no subscribe proof.
pub const MAILBOX_NOTIFY_DOMAIN: SigningDomain<MailboxKey> =
    SigningDomain::new(b"pigeon.mailbox-notify.v1");

/// Signing domain of the subscribe proof of `/pigeon/intro-notify/1`, signed
/// by the device authentication key over the nonce of one notify stream and
/// bound to one node (ADR 0036 rule 3; ADR 0001 §2.3.1). It differs from
/// `pigeon.intro-read.v1` at byte 13, so a read proof is no subscribe proof.
pub const INTRO_NOTIFY_DOMAIN: SigningDomain<DeviceAuth> =
    SigningDomain::new(b"pigeon.intro-notify.v1");
