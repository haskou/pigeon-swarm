// SPDX-License-Identifier: AGPL-3.0-only
// Only `pigeon-proto` makes a signing domain, so every domain is one of its
// registered constants (E0624).
use pigeon_proto::signing_domain::{DeviceAuth, SigningDomain};

fn main() {
    let _ = SigningDomain::<DeviceAuth>::new(b"pigeon.session-binding.v1");
}
