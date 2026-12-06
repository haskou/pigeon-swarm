// SPDX-License-Identifier: AGPL-3.0-only
//! There is no empty `VerifiedListFetch`: it has no `Default`, so a proof is
//! never made out of nothing (ADR 0002 section 2.10).
use pigeon_sdk::profile::VerifiedListFetch;

fn probe() -> VerifiedListFetch {
    VerifiedListFetch::default()
}

fn main() {}
