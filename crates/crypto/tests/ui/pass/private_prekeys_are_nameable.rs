// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control: the private prekey types are public and nameable with the
//! exact paths the fail tests import, and can be moved and borrowed.
use pigeon_crypto::prekeys::{PrivateOneTimePrekeys, PrivatePrekeys};

fn borrow(_: &PrivatePrekeys, _: &PrivateOneTimePrekeys) {}

fn consume(_: PrivatePrekeys, _: PrivateOneTimePrekeys) {}

fn main() {
    let _ = (borrow, consume);
}
