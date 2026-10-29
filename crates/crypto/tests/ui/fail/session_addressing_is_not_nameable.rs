// SPDX-License-Identifier: AGPL-3.0-only
// PS-758 (ADR 0011 section 2.6, rules I1 and V5; guard replacement plan row
// C16): `Addressing` and its account-only form live in a private module, so a
// dependent crate cannot name them to opt a session out of the CB1 guard.
use pigeon_crypto::session::addressing::Addressing;

fn main() {
    let _ = core::mem::size_of::<Addressing>();
}
