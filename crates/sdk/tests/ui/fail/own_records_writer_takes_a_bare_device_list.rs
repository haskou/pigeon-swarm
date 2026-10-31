// SPDX-License-Identifier: AGPL-3.0-only
//! The writer of the own list takes the observation of the list it stores,
//! never a bare `VerifiedDeviceList` (ADR 0027 section 2.2, card PS-804).
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_store::{
    database::Database,
    own_records::{self, OwnRecords},
};

fn probe(database: &Database, records: &OwnRecords, list: &VerifiedDeviceList) {
    let _ = own_records::replace(database, None, records, list);
}

fn main() {}
