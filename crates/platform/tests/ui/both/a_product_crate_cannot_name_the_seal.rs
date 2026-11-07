// SPDX-License-Identifier: AGPL-3.0-only
//! A crate outside `pigeon-platform` cannot name the seal of the factor port (holder P23).
use pigeon_platform::keystore::seal::Sealed;

struct InMemoryStore;

impl Sealed for InMemoryStore {}

fn main() {}
