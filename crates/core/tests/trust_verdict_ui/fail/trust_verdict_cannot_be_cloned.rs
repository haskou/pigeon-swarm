// SPDX-License-Identifier: AGPL-3.0-only
//! A `TrustVerdict` has no `Clone`: one decision is applied once.
use pigeon_core::contacts::trust::TrustVerdict;

fn probe(verdict: &TrustVerdict) -> TrustVerdict {
    verdict.clone()
}

fn main() {}
