// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of a served `DeviceList` are a private field: they leave only by
//! an exit that names whose list it is, an own list only through the
//! observation step (ADR 0027 section 2.2; holder SL-HOLD-PS1114, D2, G1, T9).
use pigeon_sdk::directory::ServedDeviceList;

fn probe(served: &ServedDeviceList) -> &[u8] {
    &served.bytes
}

fn main() {}
