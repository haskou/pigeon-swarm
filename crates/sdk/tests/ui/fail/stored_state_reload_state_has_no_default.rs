// SPDX-License-Identifier: AGPL-3.0-only
//! The stored reload state has no `Default` (E0277): a state without its
//! revoked set, guard or checkpoint would drop what a stale step taught.
use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;

fn main() {
    let _: StoredReloadState = Default::default();
}
