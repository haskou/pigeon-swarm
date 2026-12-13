// SPDX-License-Identifier: AGPL-3.0-only
//! The reader of a received provisioning payload lends no seed bytes (E0599):
//! the seed of a received provisioning reaches this crate only as a `Seed`
//! that `pigeon-crypto` took out of the bound plaintext and checked against
//! the sender (`BoundProvisioning::take_seed`), so no code here parses it
//! from bytes.
use pigeon_core::linking::payload::ProvisioningPayload;

fn probe(payload: &ProvisioningPayload<'_>) {
    let _ = payload.seed_bytes();
}

fn main() {
    let _ = probe;
}
