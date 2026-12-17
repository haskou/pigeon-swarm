// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the device state tests share: the real profile database, the fixed clock and the stored record reader.

use crate::shared;
pub(crate) use crate::shared::{new_database, reopen};
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::database_key::{DatabaseKey, WrappedDatabaseKey};
use pigeon_crypto::mothers::{Account, provisioning_a};
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_store::database::Database;
use pigeon_store::device_state::DeviceState;

pub(crate) const RECORD_NAME: &str = "device.state.v1";

/// A real root key, its wrapped database key and the database key itself.
pub(crate) fn real_keys() -> (RootKey, DatabaseKey, WrappedDatabaseKey) {
    shared::real_keys("device state test password")
}

pub(crate) fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

/// Whether `state` signs with the key whose public half is `public`: an
/// intro read proof it makes verifies under `public`, and only under it.
pub(crate) fn signs_as(state: &DeviceState, public: &DeviceAuthPublicKey) -> bool {
    let account = Account::of(provisioning_a());
    let account_id = account.keys().account_id();
    let nonce = ChallengeNonce::new([7; 32]);
    let proof = state
        .intro_read_proof(b"node peer id", account_id, device(1), &nonce)
        .unwrap();
    proof
        .verify(public, b"node peer id", account_id, device(1), &nonce)
        .is_ok()
}

pub(crate) fn stored_record(database: &Database) -> Vec<u8> {
    database.get(RECORD_NAME).unwrap().unwrap().to_vec()
}
