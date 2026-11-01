// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (SL-ACCEPT864 A2): the supertrait and the message type of the signer are in a
// module no other crate can name, so neither can be implemented or built by path.
use pigeon_crypto::mailbox_write_proof::sealed::{Sealed, SignedPutMessage};

fn main() {}
