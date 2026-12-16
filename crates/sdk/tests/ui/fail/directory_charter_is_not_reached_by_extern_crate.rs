// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-directory-charter` is in the build of the SDK only as a dependency
//! of `pigeon-crypto` and `pigeon-directory`; an `extern crate` of it does
//! not find it, because cargo hands rustc the transitive crates only as
//! dependencies of other crates (E0463).
extern crate pigeon_directory_charter;

fn main() {
    let _ = pigeon_directory_charter::DirectoryCharter::mint();
}
