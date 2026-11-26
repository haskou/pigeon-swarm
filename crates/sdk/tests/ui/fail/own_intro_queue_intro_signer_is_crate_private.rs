// SPDX-License-Identifier: AGPL-3.0-only
//! The `IntroSigner` of an `OwnIntroQueue` is made inside the crate only:
//! `intro_signer` is `pub(crate)`, so a composition root cannot get intro
//! proofs over a peer id of its choice (ADR 0028 section 2.4).
use pigeon_proto::challenge::ChallengeNonce;
use pigeon_sdk::port::OwnIntroQueue;

fn probe(own: &OwnIntroQueue<'_>, nonce: &ChallengeNonce) {
    let _ = own.intro_signer().sign_intro_read(b"any node", nonce);
}

fn main() {}
