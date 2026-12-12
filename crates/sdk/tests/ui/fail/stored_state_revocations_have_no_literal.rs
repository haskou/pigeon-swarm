// SPDX-License-Identifier: AGPL-3.0-only
//! The stored revoked set has no public field: not even a struct update from
//! a loaded set can change it outside `pigeon-crypto` (E0451), whatever the
//! fields are named.
use pigeon_crypto::identity_records::device_list::reload::StoredRevocations;

fn rebuilt(loaded: StoredRevocations) -> StoredRevocations {
    StoredRevocations { ..loaded }
}

fn main() {
    let _ = rebuilt;
}
