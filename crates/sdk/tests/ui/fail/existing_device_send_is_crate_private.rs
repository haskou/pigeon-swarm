// SPDX-License-Identifier: AGPL-3.0-only
//! `ExistingDevice::send` takes the parts of the provisioning one by one; only
//! `Profile::send_linking` calls it, and it is private (E0624).
use pigeon_sdk::{linking::ExistingDevice, port::LinkingNode};

fn probe<N: LinkingNode>() {
    let _ = ExistingDevice::send::<N>;
}

fn main() {}
