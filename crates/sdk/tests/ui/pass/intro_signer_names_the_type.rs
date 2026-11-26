// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the fail tests of the `IntroSigner` (ADR 0028): the
//! same imports compile, and a function that takes an `OwnIntroQueue` and an
//! `IntroSigner` by value and signs the two typed statements is accepted, so
//! the failures cannot be the harness. It differs from the probes of
//! `own_intro_queue_intro_signer_is_crate_private` only by the forbidden call.
use pigeon_crypto::{
    intro_confirm_proof::IntroConfirmProof, intro_read_proof::IntroReadProof,
    mailbox_proof::MailboxProofError,
};
use pigeon_proto::{challenge::ChallengeNonce, mailbox_v1::IntroBlobNames};
use pigeon_sdk::port::{IntroSigner, OwnIntroQueue};

fn names_the_queue(own: &OwnIntroQueue<'_>) -> usize {
    own.account_id().as_bytes().len()
}

fn sign_intro_read(
    signer: IntroSigner<'_>,
    nonce: &ChallengeNonce,
) -> Result<IntroReadProof, MailboxProofError> {
    signer.sign_intro_read(b"any node", nonce)
}

fn sign_intro_confirm(
    signer: IntroSigner<'_>,
    nonce: &ChallengeNonce,
    names: &IntroBlobNames,
) -> Result<IntroConfirmProof, MailboxProofError> {
    signer.sign_intro_confirm(b"any node", nonce, names)
}

fn main() {}
