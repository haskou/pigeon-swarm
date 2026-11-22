// SPDX-License-Identifier: AGPL-3.0-only
//! A `ConfirmedOffer` cannot be built with a struct expression outside the
//! crate: its four fields are private, so only `LinkingOffer::confirm_typed`
//! and `LinkingOffer::confirm_displayed_match` make one, and no code sends an
//! account to a pasted or scanned code without one of the two confirmations of
//! E8 (spec section 3.2, step 2; section 3.8.6, E8).
use pigeon_crypto::identity_records::linking_bundle::{
    target::VerifiedLinkingTarget, temporary::LINKING_NONCE_BYTES, verified::VerifiedLinkingBundle,
};
use pigeon_sdk::linking::ConfirmedOffer;
use zeroize::Zeroizing;

fn probe<N>(
    node: N,
    bundle: VerifiedLinkingBundle,
    target: VerifiedLinkingTarget,
    nonce: Zeroizing<[u8; LINKING_NONCE_BYTES]>,
) -> ConfirmedOffer<N> {
    ConfirmedOffer {
        node,
        bundle,
        target,
        nonce,
    }
}

fn main() {}
