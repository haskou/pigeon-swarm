// SPDX-License-Identifier: AGPL-3.0-only
//! The verified `IdentityDoc` of the SDK cannot be made by hand: its fields are
//! private, so a front end that holds a lower doc and the keys of its own
//! making cannot present them as one a verifier accepted (ADR 0004 section 3,
//! row `pigeon-sdk` -> `pigeon-crypto`). The tuple types have their own case,
//! `verified_records_made_by_hand`.
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc as Lower;
use pigeon_sdk::{AccountKeys, VerifiedIdentityDoc};

fn probe(doc: Lower, keys: AccountKeys) {
    let _ = VerifiedIdentityDoc { doc, keys };
}

fn main() {}
