// SPDX-License-Identifier: AGPL-3.0-only
//! A `TrustVerdict` has no `Default`: no empty verdict stands for a decision that was not made.
use pigeon_core::contacts::trust::TrustVerdict;

fn probe() -> TrustVerdict {
    TrustVerdict::default()
}

fn main() {}
