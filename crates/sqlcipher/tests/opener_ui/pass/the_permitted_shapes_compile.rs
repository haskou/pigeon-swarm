// SPDX-License-Identifier: AGPL-3.0-only
//! The control: the surface the store uses compiles. One backend type, made
//! only by `connect` from a path, the database key and the choice of tables;
//! the thirteen operations of the port over the row types; an error whose
//! every variant carries a fixed class, a numeric code or a fixed pragma name,
//! matched here with no wildcard arm, so a new variant (one that would carry a
//! path, a key or a value) fails this control. The backend moves between
//! threads, as a `Database` does.
use std::path::Path;

use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_sqlcipher::{BackendError, RawHead, RawRow, SetScan, SqlCipherBackend, TAG_LEN, Tables};
use zeroize::Zeroizing;

fn moves_between_threads<T: Send + 'static>() {}

fn class(error: BackendError) -> &'static str {
    match error {
        BackendError::KeyRefused => "key refused",
        BackendError::ContainerAuthentication => "page authentication",
        BackendError::RecordAuthentication => "row not representable",
        BackendError::RecordSetAuthentication => "head or scan not representable",
        BackendError::NoEncryption => "no encryption",
        BackendError::PolicyNotApplied(pragma) => {
            let pragma: &'static str = pragma;
            pragma
        }
        BackendError::Fault(code) => {
            let _: Option<i32> = code;
            "fault"
        }
        BackendError::Protection(inner) => {
            let _: LocalProtectionError = inner;
            "protection"
        }
    }
}

fn main() {
    moves_between_threads::<SqlCipherBackend>();
    let _: fn(&Path, &DatabaseKey, Tables) -> Result<SqlCipherBackend, BackendError> =
        SqlCipherBackend::connect;
    let _: fn(&SqlCipherBackend, &str) -> Result<Option<RawRow>, BackendError> =
        SqlCipherBackend::read_row;
    let _: fn(&SqlCipherBackend, &str, &str) -> Result<Vec<(String, RawRow)>, BackendError> =
        SqlCipherBackend::rows_in_range;
    let _: fn(&SqlCipherBackend, &str) -> Result<Vec<String>, BackendError> =
        SqlCipherBackend::names_with_prefix;
    let _: fn(&SqlCipherBackend, &str, &str) -> Result<u64, BackendError> =
        SqlCipherBackend::sum_value_lengths;
    let _: fn(&SqlCipherBackend) -> Result<SetScan, BackendError> = SqlCipherBackend::scan_set;
    let _: fn(&SqlCipherBackend) -> Result<RawHead, BackendError> = SqlCipherBackend::read_head;
    let _: fn(&SqlCipherBackend, &str, &RawRow) -> Result<(), BackendError> =
        SqlCipherBackend::write_row;
    let _: fn(&SqlCipherBackend, &str) -> Result<bool, BackendError> = SqlCipherBackend::remove_row;
    let _: fn(&SqlCipherBackend, &str, &str) -> Result<usize, BackendError> =
        SqlCipherBackend::remove_range;
    let _: fn(&SqlCipherBackend, &RawHead) -> Result<(), BackendError> =
        SqlCipherBackend::write_head;
    let _: fn(&SqlCipherBackend) -> Result<(), BackendError> = SqlCipherBackend::begin;
    let _: fn(&SqlCipherBackend) -> Result<(), BackendError> = SqlCipherBackend::commit;
    let _: fn(&SqlCipherBackend) -> Result<(), BackendError> = SqlCipherBackend::rollback;
    let _ = [Tables::Create, Tables::Require];
    let row = RawRow {
        seq: 1,
        tag: [0; TAG_LEN],
        value: Zeroizing::new(vec![1]),
    };
    let head = RawHead {
        writes: row.seq,
        sum: RawHead::EMPTY.sum,
    };
    let _ = SetScan {
        head,
        rows: vec![(b"name".to_vec(), row.tag)],
    };
    let _: fn(BackendError) -> &'static str = class;
}
