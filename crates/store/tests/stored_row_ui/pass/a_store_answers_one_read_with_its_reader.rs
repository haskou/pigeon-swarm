// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shapes, the control of every case in `fail/`: an implementor of the port
//! answers a read with the reader of that read, once; the views of the store are such
//! implementors.
use std::collections::HashMap;

use pigeon_crypto::session::record::{
    ExportedSessionRecord, SessionRecordAddress, SessionRecordStore, SessionStoreFailure,
    StoredRowReader,
};
use pigeon_store::{database::Database, sessions::SessionTable};
use zeroize::Zeroizing;

struct Table(HashMap<String, Vec<u8>>);

impl SessionRecordStore for Table {
    fn read_record(
        &self,
        address: &SessionRecordAddress,
        reader: StoredRowReader<'_>,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        let stored = self.0.get(address.as_str());
        Ok(stored.map(|bytes| reader.record(Zeroizing::new(bytes.clone()))))
    }

    fn write_record(
        &mut self,
        address: &SessionRecordAddress,
        record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        self.0.insert(address.as_str().to_owned(), record.to_vec());
        Ok(())
    }
}

fn view(database: &Database) -> impl SessionRecordStore + '_ {
    SessionTable::new(database)
}

fn main() {
    let _ = view;
    let _ = Table(HashMap::new());
}
