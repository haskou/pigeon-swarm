// SPDX-License-Identifier: AGPL-3.0-only
// Negative control of the `history_*` and `record_keys_*` boundary cases: each
// function below is the accepted shape next to a refused one, with the same
// imports, so a case fails for the shape its name states and not for an
// unresolved name.
use pigeon_crypto_primitives::local_protection::{self, RecordError, RecordKeys};
use pigeon_crypto_primitives::seed::{DeriveError, HistoryRoot};
use pigeon_keys::aead::{self, ObjectKey};

fn the_history_root_makes_the_object_key(
    root: &HistoryRoot,
    header: &[u8; 35],
) -> Result<ObjectKey, DeriveError> {
    root.object_key(header)
}

fn the_object_key_seals_an_object(
    root: &HistoryRoot,
    header: &[u8; 35],
) -> Result<(), DeriveError> {
    let object_key = root.object_key(header)?;
    let mut body = [0_u8; 4];
    let _ = aead::seal_object(&object_key, &[0_u8; 12], b"", &mut body);
    Ok(())
}

fn the_database_key_makes_the_record_keys(
    database_key: &[u8; 32],
) -> Result<RecordKeys, RecordError> {
    local_protection::record_keys(database_key)
}

fn the_record_keys_make_and_check_a_tag(keys: &RecordKeys) -> Result<(), RecordError> {
    let tag = keys.tag("name", 1, b"value")?;
    keys.verify("name", 1, b"value", &tag)?;
    let mut sum = [0_u8; 32];
    keys.add(&mut sum, &tag)?;
    keys.remove(&mut sum, &tag)
}

fn main() {
    let _ = (
        the_history_root_makes_the_object_key,
        the_object_key_seals_an_object,
        the_database_key_makes_the_record_keys,
        the_record_keys_make_and_check_a_tag,
    );
}
