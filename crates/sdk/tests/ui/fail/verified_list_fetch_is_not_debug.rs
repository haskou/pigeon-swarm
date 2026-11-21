// SPDX-License-Identifier: AGPL-3.0-only
//! `VerifiedListFetch` has no `Debug`: it names the device of a contact, so it
//! is never formatted into a log line or an error text (ADR 0002 section 2.10).
use pigeon_sdk::profile::VerifiedListFetch;

fn probe(proof: &VerifiedListFetch) -> String {
    format!("{proof:?}")
}

fn main() {}
