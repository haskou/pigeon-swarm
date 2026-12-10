// SPDX-License-Identifier: AGPL-3.0-only
//! No crate outside `pigeon-crypto` turns bytes into an `ExportedSessionRecord`: the bytes
//! constructor is private to crypto, so a record exists only from a row a store handed back
//! inside a read that crypto started (ADR 0011 section 2.6).
use pigeon_crypto::session::record::ExportedSessionRecord;
use zeroize::Zeroizing;

fn probe() -> ExportedSessionRecord {
    ExportedSessionRecord::from_stored_bytes(Zeroizing::new(vec![2_u8]))
}

fn main() {}
