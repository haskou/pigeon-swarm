// SPDX-License-Identifier: AGPL-3.0-only
//! The proof that a verified answer fetched a device list cannot be made by
//! hand: its field is private to `first_send.rs`, so no caller can name an
//! address as fetched without the answer that verified (ADR 0002 section 2.10;
//! `ListsFetched::record`).
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_sdk::profile::VerifiedListFetch;

fn probe(address: SessionRecordAddress) {
    let _ = VerifiedListFetch { address };
}

fn main() {}
