// SPDX-License-Identifier: AGPL-3.0-only
//! Only `pigeon-crypto`, `pigeon-platform`, `pigeon-store` and `pigeon-key-protection` depend
//! on `pigeon-key-protection-charter` (ADR 0004 section 13.3): its path does not resolve in the
//! adapter crate (E0432).
use pigeon_key_protection_charter::KeyProtectionCharter;

fn main() {
    let _ = size_of::<KeyProtectionCharter>();
}
