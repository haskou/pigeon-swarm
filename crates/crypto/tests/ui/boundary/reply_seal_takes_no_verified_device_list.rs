// SPDX-License-Identifier: AGPL-3.0-only
//! The confirmed linking reply (kind `0x01`) is sealed only with the
//! `SendReadyConfirmation` that `BoundProvisioning::decide_reply` returns
//! (ADR 0025 section 9.7): a `VerifiedDeviceList` where the proof belongs, the
//! carried one or any other, does not compile (E0308).
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_crypto::secret_payload::SecretPayload;
use pigeon_crypto::session::linking::responder::BoundProvisioning;

fn seal_on_a_list(
    bound: &mut BoundProvisioning,
    carried: VerifiedDeviceList,
    reply: &SecretPayload,
) {
    let _ = bound.seal_confirmed_reply(carried, reply);
}

fn main() {
    let _ = seal_on_a_list;
}
