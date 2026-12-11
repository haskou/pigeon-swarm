// SPDX-License-Identifier: AGPL-3.0-only
// A prefix names rows to delete and opens nothing. The
// import takes a `SessionPeer`, the row lookup takes a `SessionRecordAddress`, and neither
// comes from a prefix: a key from a stored revoked set never becomes a session.
// `remote_device_is_built_only_by_a_verified_list.rs` holds the other half: no public
// constructor of `RemoteDevice`.
use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::record::{
    SessionRecordAddress, SessionRecordKeyPrefix, SessionRecordStore, StoredRowReader,
};

fn main() {
    fn import(
        store: &dyn SessionRecordStore,
        own: &IdentityPrivateKey,
        own_keys: &AccountKeys,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        prefix: &SessionRecordKeyPrefix,
        clock: Arc<dyn Clock>,
    ) {
        let _ = Session::import_stored(
            store,
            own,
            own_keys,
            own_device_id,
            registration_id,
            prefix,
            clock,
        );
    }
    fn read(
        store: &dyn SessionRecordStore,
        prefix: &SessionRecordKeyPrefix,
        reader: StoredRowReader<'_>,
    ) {
        let _ = store.read_record(prefix, reader);
    }
    fn address(prefix: &SessionRecordKeyPrefix) -> SessionRecordAddress {
        SessionRecordAddress::of(prefix).unwrap()
    }
    let _ = (import, read, address);
}
