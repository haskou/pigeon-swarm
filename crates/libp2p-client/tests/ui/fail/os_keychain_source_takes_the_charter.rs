// SPDX-License-Identifier: AGPL-3.0-only
//! The one product constructor of the sealed T1 factor source takes the key protection charter
//! (ADR 0008 section 2.3 rule 5(a), ADR 0004 section 13.3), which `pigeon-libp2p-client` cannot name: a call
//! without it does not compile (E0061).
use pigeon_platform::keystore::{OsKeychainSource, os_keychain_source};

fn source() -> OsKeychainSource {
    os_keychain_source()
}

fn main() {
    let _ = source;
}
