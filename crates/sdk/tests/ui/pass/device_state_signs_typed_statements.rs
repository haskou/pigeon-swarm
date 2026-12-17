// SPDX-License-Identifier: AGPL-3.0-only
//! The control of `fail/device_state_lends_no_raw_key.rs`: with the same imports, the public half
//! of the device key and a typed signature of the device state compile.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::intro_read_proof::IntroReadProof;
use pigeon_crypto::mailbox_proof::MailboxProofError;
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_store::device_state::DeviceState;

fn public_half(state: &DeviceState) -> Result<DeviceAuthPublicKey, CryptoError> {
    state.public_key()
}

fn typed_signature(
    state: &DeviceState,
    account_id: &AccountId,
    device_id: DeviceId,
    nonce: &ChallengeNonce,
) -> Result<IntroReadProof, MailboxProofError> {
    state.intro_read_proof(b"node", account_id, device_id, nonce)
}

fn main() {
    let _ = (public_half, typed_signature);
}
