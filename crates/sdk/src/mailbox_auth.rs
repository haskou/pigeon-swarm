// SPDX-License-Identifier: AGPL-3.0-only
//! The one authentication key a messenger registers and reads its mailboxes
//! with (spec §3.2: each device has its own authentication key, used to
//! register and read mailboxes).
//!
//! Every inbox of a device uses that same key, so the node sees one key per
//! device and the `DeviceList` entry matches what the mailboxes carry. The key
//! is shared by reference counting, never copied: [`DeviceAuthKey`] has no
//! `Clone`.

use std::sync::{Arc, OnceLock};

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_store::device_state::DeviceState;

use crate::error::SdkError;

/// The key of one messenger, shared by the messenger and each of its
/// receivers through an [`Arc`].
pub(crate) enum MailboxAuth {
    /// The key of a device that keeps a profile: the one in its
    /// [`DeviceState`].
    Stored(Arc<DeviceState>),
    /// A device that keeps no profile (the CLI): a key made on first use and
    /// kept for the life of the messenger, so that its inboxes still share one.
    Ephemeral(OnceLock<DeviceAuthKey>),
}

impl MailboxAuth {
    /// The key of the device behind `device`.
    pub(crate) const fn stored(device: Arc<DeviceState>) -> Self {
        Self::Stored(device)
    }

    /// A key that is made when first asked for.
    pub(crate) const fn ephemeral() -> Self {
        Self::Ephemeral(OnceLock::new())
    }

    /// The one key of this device.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] when an ephemeral key cannot be generated.
    pub(crate) fn key(&self) -> Result<&DeviceAuthKey, SdkError> {
        match self {
            Self::Stored(device) => Ok(device.auth_key()),
            Self::Ephemeral(cell) => {
                if let Some(key) = cell.get() {
                    return Ok(key);
                }
                // A racing caller that loses drops its key, which zeroizes.
                let fresh = DeviceAuthKey::generate()?;
                Ok(cell.get_or_init(|| fresh))
            }
        }
    }
}
