// SPDX-License-Identifier: AGPL-3.0-only
//! The provisioning of device linking on the session layer (ADR 0025 §2.8,
//! amending ADR 0011 §2.6; card PS-680).
//!
//! The provisioning is a session-starting message from an existing device to
//! the temporary identity of a linking invitation, bound with CB1 like every
//! first message. The temporary device has no `DeviceList`, so its side of the
//! binding comes from the verified linking bundle instead:
//!
//! - **Existing device (initiator, state `0x02`):**
//!   [`ProvisioningSession::start`](initiator::ProvisioningSession::start) takes a `VerifiedLinkingTarget` and nothing
//!   else (no `PublicBundle`, no account id), so the session can only be
//!   started to a bundle whose three signature checks passed. CB1 rules I1 to
//!   I4 run through [`ProvisioningSession::bind`](initiator::ProvisioningSession::bind) and
//!   [`PendingProvisioning::seal`](initiator::PendingProvisioning::seal), which seals the one
//!   [`ProvisioningPlaintext`](plaintext::ProvisioningPlaintext) of the full 256 KiB size and nothing else. The
//!   session sends exactly that one message and accepts exactly one
//!   `SignalMessage` back ([`ProvisioningSession::open_reply`](initiator::ProvisioningSession::open_reply)), never a
//!   `PreKeySignalMessage`. It has no store, export or plain `encrypt`: it lives
//!   in memory, inside the pending-linking state, and is wiped with it.
//! - **New device (responder, state `0x01`):** [`UnboundProvisioning::open`](responder::UnboundProvisioning::open)
//!   decrypts with the temporary identity, device key and prekeys on copies
//!   (decrypt-then-bind, PS-594 review F7), refuses any plaintext that is not
//!   exactly the 256 KiB padded size and in canonical padding (the unpad floor
//!   of ADR 0025 §2.8.1, value LV8), and lends the frame for verification only.
//!   [`UnboundProvisioning::bind`](responder::UnboundProvisioning::bind) verifies CB1 with the responder fields
//!   (temporary `AccountId`, device 1, temporary device key) and releases a
//!   [`BoundProvisioning`](responder::BoundProvisioning), which sends exactly one reply and only after R3
//!   ([`BoundProvisioning::seal_reply`](responder::BoundProvisioning::seal_reply)).
//!
//! The padding header written and read here is the layout of
//! `pigeon-core`'s `padding` module (one version byte, the payload length as a
//! big-endian `u32`, the payload, zero bytes). It is repeated here because the
//! padded plaintext must be built inside one `SecretPayload` (ADR 0025 §2.8.1,
//! "Secret exit"): core's `pad` returns a `Vec<u8>`, which the seed and the
//! private write keys must never pass through. Nothing cryptographic is new:
//! the message is libsignal's, the binding is CB1's and the buffer is the
//! existing `SecretPayload`.

pub mod error;
pub mod initiator;
pub mod plaintext;
pub mod responder;

#[cfg(test)]
mod tests;
