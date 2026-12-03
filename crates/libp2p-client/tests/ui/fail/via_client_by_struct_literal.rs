// SPDX-License-Identifier: AGPL-3.0-only
//! A `ViaClient` is not made by hand (E0451): only `DirectoryClient` makes one, so no request reaches
//! a node past its typed calls (ADR 0027 section 2.2).
use std::marker::PhantomData;

use pigeon_sdk::port::ViaClient;

fn main() {
    let _via = ViaClient {
        client: PhantomData,
    };
}
