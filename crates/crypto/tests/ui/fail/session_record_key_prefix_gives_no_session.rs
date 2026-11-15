// SPDX-License-Identifier: AGPL-3.0-only
// PS-920 (holder of PS-348, case A4): a prefix names rows to delete and opens nothing. The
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
    ExportedSessionRecord, SessionRecordAddress, SessionRecordKeyPrefix, SessionRecordStore,
};

fn main() {
    fn import(
        own: &IdentityPrivateKey,
        own_keys: &AccountKeys,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        prefix: &SessionRecordKeyPrefix,
        record: ExportedSessionRecord,
        clock: Arc<dyn Clock>,
    ) {
        let _ = Session::import_record(
            own,
            own_keys,
            own_device_id,
            registration_id,
            prefix,
            record,
            clock,
        );
    }
    fn read(store: &dyn SessionRecordStore, prefix: &SessionRecordKeyPrefix) {
        let _ = store.read_record(prefix);
    }
    fn address(prefix: &SessionRecordKeyPrefix) -> SessionRecordAddress {
        SessionRecordAddress::of(prefix).unwrap()
    }
    let _ = (import, read, address);
}
