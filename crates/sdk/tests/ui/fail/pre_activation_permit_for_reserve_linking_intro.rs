// SPDX-License-Identifier: AGPL-3.0-only
//! The sends of an existing device take a `SendPermit` only: a pre-activation
//! permit cannot stand in for the removed-state refusal (holder
//! SL-HOLD-PS1114, B6, S5, T8).
use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_sdk::port::{LinkingNode, PreActivationPermit};

async fn probe<N: LinkingNode>(
    node: &mut N,
    bundle: &VerifiedLinkingBundle,
    permit: PreActivationPermit<'_>,
) {
    let _ = node.reserve_linking_intro(bundle, permit).await;
}

fn main() {}
