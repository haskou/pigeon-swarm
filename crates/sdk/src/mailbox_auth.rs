// SPDX-License-Identifier: AGPL-3.0-only
//! The one authentication key a messenger registers and reads its mailboxes
//! with (spec §3.2: each device has its own authentication key, used to
//! register and read mailboxes).
//!
//! Every inbox of a device uses that same key, so the node sees one key per
//! device and the `DeviceList` entry matches what the mailboxes carry. The key
//! is the one in the device's [`DeviceState`], shared by reference counting and
//! never copied: [`DeviceAuthKey`] has no `Clone`. There is no way to build a
//! messenger with another key (PS-392): an app with a profile can only register
//! the key its `DeviceList` lists.

use std::sync::Arc;

use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_store::device_state::DeviceState;

/// The key of one messenger, shared by the messenger and each of its
/// receivers through an [`Arc`].
pub(crate) struct MailboxAuth(Arc<DeviceState>);

impl MailboxAuth {
    /// The key of the device behind `device`.
    pub(crate) const fn new(device: Arc<DeviceState>) -> Self {
        Self(device)
    }

    /// The one key of this device.
    pub(crate) fn key(&self) -> &DeviceAuthKey {
        self.0.auth_key()
    }
}
