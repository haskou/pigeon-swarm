// SPDX-License-Identifier: AGPL-3.0-only
//! An `IntroSigner` is not made by hand (E0451): a profile hands it out after the removed-state refusal
//! (ADR 0028 section 2.4).
use pigeon_sdk::port::IntroSigner;

fn made_of(signer: IntroSigner<'_>) {
    let _another = IntroSigner { ..signer };
}

fn main() {}
