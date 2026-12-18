// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection charter is held by a crate edge (ADR 0004 section 13.3): only
//! `pigeon-crypto`, `pigeon-platform`, `pigeon-store` and `pigeon-key-protection` depend on
//! `pigeon-key-protection-charter`, so its path does not resolve in the SDK (E0433).

fn main() {
    let _ = pigeon_key_protection_charter::KeyProtectionCharter::mint();
}
