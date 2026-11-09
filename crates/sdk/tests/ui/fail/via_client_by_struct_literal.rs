// SPDX-License-Identifier: AGPL-3.0-only
//! A `ViaClient` cannot be built with a struct expression: only
//! `DirectoryClient` makes one, so no raw directory request reaches a node
//! past its typed calls (holder SL-HOLD-PS1114, B4, T7).
use std::marker::PhantomData;

use pigeon_sdk::port::ViaClient;

fn probe() -> ViaClient {
    ViaClient {
        client: PhantomData,
    }
}

fn main() {}
