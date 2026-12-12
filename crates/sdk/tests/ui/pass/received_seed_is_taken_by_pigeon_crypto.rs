// SPDX-License-Identifier: AGPL-3.0-only
//! Control of `received_payload_lends_no_seed_bytes`: the permitted route to
//! the seed of a received provisioning compiles. `pigeon-crypto` reads the 64
//! bytes of the seed slot after the frame, checks that the seed is the sender's
//! and wipes them; the caller gets a `Seed`, never bytes.
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::linking::{error::ProvisioningError, responder::BoundProvisioning};

fn take(bound: &mut BoundProvisioning) -> Result<Seed, ProvisioningError> {
    bound.take_seed()
}

fn main() {
    let _ = take;
}
