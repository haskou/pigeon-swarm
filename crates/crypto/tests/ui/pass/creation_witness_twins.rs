// SPDX-License-Identifier: AGPL-3.0-only
// Negative control of the `creation_*` and `first_device_list_*` boundary cases
// (ADR 0028 section 2.2 rule 2): each function below is the accepted shape
// next to a refused one, with the same imports, so a case fails for the shape
// its name states and not for an unresolved name.
use pigeon_crypto::creation::{CreationWitness, PendingSeed, begin};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::{ConfirmError, CryptoError, RecordError};
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::seed::Seed;

fn the_confirmation_gives_the_witness(
    pending: PendingSeed,
) -> Result<(Seed, CreationWitness), ConfirmError> {
    pending.confirm("abcd")
}

fn the_first_list_spends_the_witness(
    seed: &Seed,
    creation: CreationWitness,
    device_id: DeviceId,
    device_key: &DeviceAuthPublicKey,
) -> Result<Vec<u8>, RecordError> {
    let identity = seed.identity().map_err(|_| RecordError::Internal)?;
    let identity_pq = seed.identity_pq().map_err(|_| RecordError::Internal)?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    signer.first_device_list(creation, device_id, device_key)
}

fn a_creation_starts_with_begin() -> Result<PendingSeed, CryptoError> {
    begin()
}

fn main() {
    let _ = (
        the_confirmation_gives_the_witness,
        the_first_list_spends_the_witness,
        a_creation_starts_with_begin,
    );
}
