// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of a write grant record, as the unit tests of both readers build them.

/// The record of a grant for `network` at registration version 1.
pub(super) fn record(network: &[u8]) -> Vec<u8> {
    let mut bytes = vec![1, u8::try_from(network.len()).expect("short")];
    bytes.extend_from_slice(network);
    bytes.extend_from_slice(&[0xA5; 32]);
    bytes.extend_from_slice(&[0x5A; 32]);
    bytes.extend_from_slice(&1_u64.to_be_bytes());
    bytes.push(6);
    bytes.extend_from_slice(b"node-a");
    bytes
}
