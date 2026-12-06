// SPDX-License-Identifier: AGPL-3.0-only
//! What the unit tests of the outbox share: a session address from a real
//! verified `DeviceList`, a profile database with a real key and short ids.

use pigeon_core::outbox::MessageId;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::record::SessionRecordAddress;

use crate::database::Database;
use crate::test_fixture::{real_keys, remote_device};

const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// The address of device `id` holding `key` in the account of a fixed seed.
pub(super) fn address_of(id: u8, key: DeviceAuthPublicKey) -> SessionRecordAddress {
    SessionRecordAddress::of(&remote_device(SEED, id, key)).unwrap()
}

/// The account of the fixed seed of [`address_of`].
pub(super) fn account() -> AccountId {
    let seed = Seed::from_provisioning(SEED).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    *RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .keys()
        .account_id()
}

/// An id whose 16 bytes are all `byte`.
pub(super) const fn id(byte: u8) -> MessageId {
    MessageId::from_bytes([byte; 16])
}

/// A database created with a real key of the chain, on a file that lives as
/// long as the value.
pub(super) struct Profile {
    _directory: tempfile::TempDir,
    pub(super) database: Database,
}

impl Profile {
    pub(super) fn new() -> Self {
        let (_, database_key, _) = real_keys("outbox unit test password");
        let directory = tempfile::tempdir().unwrap();
        let database =
            Database::create(&directory.path().join("profile.db"), &database_key).unwrap();
        Self {
            _directory: directory,
            database,
        }
    }
}
