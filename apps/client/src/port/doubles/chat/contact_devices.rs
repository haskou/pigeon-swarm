// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on the devices of a contact.
//!
//! It keeps no change by itself: a test writes the list the next read gives.

use super::{ChatCall, ChatDouble};
use crate::port::chat::{
    AccountKey, ContactDevicesPort, DeviceLine, DeviceLineId, DeviceLineKind, DeviceLinesFault,
    NotEnded, PortFuture,
};

/// The change `kind` of `count` devices, numbered `id` and seen `seen_unix_s`
/// after 1970.
pub(crate) const fn device_line(
    id: u64,
    kind: DeviceLineKind,
    count: u32,
    seen_unix_s: Option<u64>,
) -> DeviceLine {
    DeviceLine {
        id: DeviceLineId::new(id),
        kind,
        count,
        seen_unix_s,
    }
}

impl ContactDevicesPort for ChatDouble {
    fn contact_devices(
        &self,
        account: AccountKey,
    ) -> PortFuture<Result<Vec<DeviceLine>, DeviceLinesFault>> {
        self.record(ChatCall::ContactDevices(account));
        let answer = self.script.borrow().contact_devices.clone();
        Box::pin(std::future::ready(answer))
    }

    fn end_contact_devices(&self, line: DeviceLineId) -> PortFuture<Result<(), NotEnded>> {
        self.record(ChatCall::EndContactDevices(line));
        let answer = self.script.borrow().devices_ended;
        Box::pin(std::future::ready(answer))
    }
}
