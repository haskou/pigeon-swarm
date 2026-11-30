// SPDX-License-Identifier: AGPL-3.0-only
//! A `TrustVerdict` has no `Deserialize`: no bytes from a file or a wire stand for a decision.
use pigeon_core::contacts::trust::TrustVerdict;

fn needs_deserialize<T: serde::de::DeserializeOwned>() {}

fn probe() {
    needs_deserialize::<TrustVerdict>();
}

fn main() {}
