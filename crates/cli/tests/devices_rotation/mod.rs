// SPDX-License-Identifier: AGPL-3.0-only
//! The rotation lines of `devices` (card PS-1437, criterion 3), on values: the
//! text of the line for each network the SDK read gives. Included in
//! `commands/devices.rs` as its test module (`#[path]`), so the tests see the
//! private function they drive. The read itself is tested in the SDK and the
//! whole command through the real binary (`tests/notices/rotation_lines/mod.rs`).

// Test helper functions: the `allow-*-in-tests` keys of `clippy.toml` do not
// reach them (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_sdk::NetworkId;

use super::write_unfinished_rotations;

fn written(networks: &[&[u8]]) -> String {
    let networks: Vec<NetworkId> = networks
        .iter()
        .map(|bytes| NetworkId::new(bytes.to_vec()).unwrap())
        .collect();
    let mut out = Vec::new();
    write_unfinished_rotations(&mut out, &networks).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn no_unfinished_rotation_writes_no_line() {
    assert_eq!(written(&[]), "");
}

#[test]
fn a_network_is_one_line_with_its_id_as_hexadecimal() {
    assert_eq!(
        written(&[b"public"]),
        "mailbox rotation not finished in network 7075626c6963: it continues at the next receive\n"
    );
}

#[test]
fn the_id_is_written_byte_for_byte_whatever_the_bytes() {
    assert_eq!(
        written(&[&[0x00, 0x0f, 0xf0, 0xff]]),
        "mailbox rotation not finished in network 000ff0ff: it continues at the next receive\n"
    );
}

#[test]
fn each_network_is_its_own_line_in_the_order_given() {
    assert_eq!(
        written(&[b"private", b"public"]),
        "mailbox rotation not finished in network 70726976617465: it continues at the next receive\n\
         mailbox rotation not finished in network 7075626c6963: it continues at the next receive\n"
    );
}
