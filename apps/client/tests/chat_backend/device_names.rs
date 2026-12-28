// SPDX-License-Identifier: AGPL-3.0-only
//! The name of an own device on the real library: it is set, it outlives the end
//! of the program, it is changed, and it is removed for good.

use std::path::Path;

use pigeon_client::backend::Backends;
use pigeon_client::port::chat::{LocalNameText, NameFault, SessionPort as _};
use pigeon_client::port::devices::{DeviceNameFault, DeviceRow, OwnDeviceId};

use super::support::{block_on, opened};
use super::{node_address, opened_again};

/// The one row of the own devices of `backends`.
#[track_caller]
fn own_row(backends: &Backends) -> DeviceRow {
    let mut rows = match block_on(backends.chat.own_devices()) {
        Ok(devices) => devices.rows,
        Err(fault) => panic!("the own devices were not read: {fault:?}"),
    };
    assert_eq!(rows.len(), 1);
    rows.remove(0)
}

/// The name on `row`.
fn name_of(row: &DeviceRow) -> Option<&str> {
    row.name.as_ref().map(LocalNameText::as_text)
}

/// Gives `device` the name `name`, or removes the one it has.
fn give(
    backends: &Backends,
    device: OwnDeviceId,
    name: Option<&str>,
) -> Result<(), DeviceNameFault> {
    let name = name.map(|name| LocalNameText::new(name.to_owned()));
    block_on(backends.chat.name_own_device(device, name))
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_name_of_this_device_is_set_read_after_a_restart_changed_and_removed() {
    let node = node_address();
    let (dir, ada, _) = opened(&node, "Ada Lovelace");
    let dir: &Path = dir.path();
    let row = own_row(&ada);
    let fingerprint = row.fingerprint.clone();
    assert_eq!(name_of(&row), None);

    assert_eq!(give(&ada, row.id, Some("Desk")), Ok(()));
    let named = own_row(&ada);
    assert_eq!(name_of(&named), Some("Desk"));
    // The number stands for the same key at each read.
    assert_eq!(named.id, row.id);
    assert_eq!(named.fingerprint, fingerprint);

    // What the library refuses changes nothing: the name is there after the
    // restart.
    let refused = give(&ada, row.id, Some("De\u{7}sk"));
    let control = DeviceNameFault::Text(NameFault::ControlCharacter);
    assert_eq!(refused, Err(control));
    drop(ada);

    let ada = opened_again(dir, &node);
    // No list was read in this run yet, so no number names a device.
    let unread = give(&ada, row.id, Some("Other"));
    assert_eq!(unread, Err(DeviceNameFault::NotListed));
    let row = own_row(&ada);
    assert_eq!(name_of(&row), Some("Desk"));
    assert_eq!(row.fingerprint, fingerprint);

    assert_eq!(give(&ada, row.id, Some("Kitchen")), Ok(()));
    assert_eq!(name_of(&own_row(&ada)), Some("Kitchen"));
    assert_eq!(give(&ada, row.id, None), Ok(()));
    assert_eq!(name_of(&own_row(&ada)), None);
    drop(ada);

    let ada = opened_again(dir, &node);
    assert_eq!(name_of(&own_row(&ada)), None);
}
