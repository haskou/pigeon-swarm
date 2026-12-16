// SPDX-License-Identifier: AGPL-3.0-only
//! The stored reload state has no public field: not even a struct update from
//! a loaded state can change it outside `pigeon-crypto` (E0451), whatever the
//! fields are named.
use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;

fn rebuilt(loaded: StoredReloadState) -> StoredReloadState {
    StoredReloadState { ..loaded }
}

fn main() {
    let _ = rebuilt;
}
