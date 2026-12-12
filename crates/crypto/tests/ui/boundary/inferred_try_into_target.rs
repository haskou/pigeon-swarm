// SPDX-License-Identifier: AGPL-3.0-only
// A key whose type is only inferred from the sink: `TryFrom::try_from` with
// no target named, then a libsignal constructor that takes it by value.
use libsignal_protocol::IdentityKey;

fn inferred(bytes: &[u8]) -> usize {
    let parsed = TryFrom::try_from(bytes).unwrap();
    IdentityKey::new(parsed).serialize().len()
}

fn main() {
    let _ = inferred(&[]);
}
