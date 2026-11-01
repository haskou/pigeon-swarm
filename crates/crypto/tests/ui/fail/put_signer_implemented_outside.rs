// SPDX-License-Identifier: AGPL-3.0-only
// PS-864 (SL-HOLD863): the signer of a `Put` is sealed. A type of another crate cannot
// implement it, so any 32 bytes dressed as a signer do not reach `MailboxWriteProof::sign`.
use pigeon_crypto::mailbox_write_proof::PutSigner;

struct AnyBytes([u8; 32]);

impl PutSigner for AnyBytes {}

fn main() {}
