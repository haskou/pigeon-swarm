// SPDX-License-Identifier: AGPL-3.0-only
//! Control of `own_api_account_seed_is_crate_private`: the permitted exit of
//! the seed of an account compiles. The account writes its own seed into the
//! secret plaintext of a provisioning, which leaves only sealed; the caller
//! never holds the seed.
use pigeon_core::account::Account;
use pigeon_crypto::session::linking::{error::ProvisioningError, plaintext::ProvisioningPlaintext};

fn write(
    account: &Account,
    plaintext: &mut ProvisioningPlaintext,
) -> Result<(), ProvisioningError> {
    account.provision_seed_into(plaintext)
}

fn main() {
    let _ = write;
}
