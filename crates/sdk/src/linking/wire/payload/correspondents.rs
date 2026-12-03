// SPDX-License-Identifier: AGPL-3.0-only
//! The writer of the accepted correspondents section of the provisioning payload (spec section
//! 3.8.7, ADR 0025 section 2.8.2): the accounts the existing device accepted (ADR 0021 section
//! 2.5), which the new device stores at activation so that it can answer them like the device that
//! linked it. The layout, its bound and the reader are in `pigeon_core::linking::payload`.

use pigeon_crypto::{account::ACCOUNT_ID_LEN, session::linking::plaintext::ProvisioningPlaintext};

use super::PayloadWriteError;

/// Writes the section for `accounts`, which the caller has put in strictly
/// ascending order, without the sender's own account and with at most
/// `MAX_CARRIED_CORRESPONDENTS` entries (`plan_grants` makes that list).
///
/// # Errors
///
/// [`PayloadWriteError::TooManyCorrespondents`] past what the two-byte count
/// holds; [`PayloadWriteError::Plaintext`] when the room of the plaintext is
/// passed.
pub(super) fn write(
    plaintext: &mut ProvisioningPlaintext,
    accounts: &[[u8; ACCOUNT_ID_LEN]],
) -> Result<(), PayloadWriteError> {
    let count =
        u16::try_from(accounts.len()).map_err(|_| PayloadWriteError::TooManyCorrespondents)?;
    plaintext.extend_from_slice(&count.to_be_bytes())?;
    for account in accounts {
        plaintext.extend_from_slice(account)?;
    }
    Ok(())
}
