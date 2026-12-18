// SPDX-License-Identifier: AGPL-3.0-only
//! One R3 decision seals one confirmed reply (ADR 0025 section 9.7): the seal
//! takes the `SendReadyConfirmation` by value, so a second seal with the same
//! confirmation does not compile (E0382).
use pigeon_crypto::secret_payload::SecretPayload;
use pigeon_crypto::session::linking::responder::BoundProvisioning;
use pigeon_crypto::session::send_ready::SendReadyConfirmation;

fn seal_twice(
    bound: &mut BoundProvisioning,
    confirmation: SendReadyConfirmation,
    reply: &SecretPayload,
) {
    let _ = bound.seal_confirmed_reply(confirmation, reply);
    let _ = bound.seal_confirmed_reply(confirmation, reply);
}

fn main() {
    let _ = seal_twice;
}
