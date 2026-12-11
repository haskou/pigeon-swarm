// SPDX-License-Identifier: AGPL-3.0-only
//! A store cannot keep the reader of one read for later: the reader borrows the read it was
//! made for, so it cannot be stored in the store and spent on bytes of another moment.
use std::cell::RefCell;

use pigeon_crypto::session::record::{
    ExportedSessionRecord, SessionRecordAddress, SessionRecordStore, SessionStoreFailure,
    StoredRowReader,
};

struct Hoarder {
    kept: RefCell<Option<StoredRowReader<'static>>>,
}

impl SessionRecordStore for Hoarder {
    fn read_record(
        &self,
        _address: &SessionRecordAddress,
        reader: StoredRowReader<'_>,
    ) -> Result<Option<ExportedSessionRecord>, SessionStoreFailure> {
        self.kept.replace(Some(reader));
        Ok(None)
    }

    fn write_record(
        &mut self,
        _address: &SessionRecordAddress,
        _record: &[u8],
    ) -> Result<(), SessionStoreFailure> {
        Ok(())
    }
}

fn main() {}
