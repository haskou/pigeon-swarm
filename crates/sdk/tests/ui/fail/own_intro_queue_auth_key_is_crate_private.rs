// SPDX-License-Identifier: AGPL-3.0-only
//! The device key of an `OwnIntroQueue` is not reachable from outside the crate:
//! `auth_key` is `pub(crate)`, so no caller can sign bytes of its own with it
//! (ADR 0028 section 2.4).
use pigeon_sdk::port::OwnIntroQueue;

fn probe(own: &OwnIntroQueue<'_>) {
    let _ = own.auth_key().sign(b"any bytes");
}

fn main() {}
