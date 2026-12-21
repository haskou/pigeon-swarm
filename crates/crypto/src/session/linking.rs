// SPDX-License-Identifier: AGPL-3.0-only
//! The provisioning of device linking on the session layer (ADR 0025 section
//! 2.8, amending ADR 0011 section 2.6): a first message to the temporary
//! identity, bound with CB1 from the verified linking bundle.
//!
//! - Existing device (`0x02`): `ProvisioningSession::start` takes only a
//!   `VerifiedLinkingTarget`, seals one 256 KiB `ProvisioningPlaintext`,
//!   accepts one `SignalMessage` back; no store, export or plain `encrypt`.
//! - New device (`0x01`): `UnboundProvisioning::open` decrypts on copies,
//!   refuses a plaintext not exactly 256 KiB in canonical padding (LV8); `bind`
//!   gives a `BoundProvisioning` that sends one reply: the confirmed reply
//!   after R3 on every answer (`decide_reply`), the refused reply from its
//!   fixed body alone (ADR 0025 section 9.7).
//!
//! The `pigeon-core` padding layout is repeated so the plaintext stays in one
//! `SecretPayload` (section 2.8.1). Notes: ADR 0025 section 2.8.8,
//! `session/linking.rs`.

pub mod error;
pub mod initiator;
pub mod plaintext;
mod refused;
pub mod responder;

/// The body of the refused reply: `reply_version 0x01` then `kind 0x02`, and
/// nothing else (ADR 0025 section 9.7). The one definition; the writer of the
/// SDK writes it and `refused` checks the padded plaintext against it.
pub const REFUSED_REPLY_BODY: [u8; 2] = [0x01, 0x02];

#[cfg(test)]
mod received_seed_tests;
#[cfg(test)]
mod tests;
