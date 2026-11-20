// SPDX-License-Identifier: AGPL-3.0-only
//! The writer of the observed set and the notices takes the transition of the
//! observation step, never a bare list (ADR 0027 section 2.2, card PS-804).
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_store::{database::Transaction, own_device_notices};

fn probe(transaction: &Transaction<'_>, list: &VerifiedDeviceList) {
    let _ = own_device_notices::commit_in(transaction, list, 0);
}

fn main() {}
