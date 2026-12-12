// SPDX-License-Identifier: AGPL-3.0-only
// A libsignal key type in a spelled type position: no crate but the key
// adapter resolves a libsignal path (ADR 0004, five-edge rule).
fn s0(a: &[u8]) -> Option<bool> {
    let k: libsignal_protocol::PublicKey = a.try_into().ok()?;
    Some(k.serialize().len() > 0)
}

fn main() {
    let _ = s0(&[]);
}
