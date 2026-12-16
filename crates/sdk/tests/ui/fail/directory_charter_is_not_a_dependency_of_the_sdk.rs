// SPDX-License-Identifier: AGPL-3.0-only
//! The directory charter is held by a crate edge (ADR 0004 section 3, ADR 0011
//! section 2.6.5): only `pigeon-crypto` and `pigeon-directory` depend on
//! `pigeon-directory-charter`, so its path does not resolve in the SDK (E0433).

fn main() {
    let _ = pigeon_directory_charter::DirectoryCharter::mint();
}
