// SPDX-License-Identifier: AGPL-3.0-only
//! The send steps take a `ConfirmedOffer`: an offer the user has not confirmed
//! (`LinkingOffer`) given to `Profile::send_linking` or to
//! `ExistingDevice::send` is a mismatched type, so no account is sent to a code
//! before the comparison of the check code (spec section 3.2, step 2; section
//! 3.8.6, E8).
use pigeon_sdk::{
    Profile, UserAuthorization,
    linking::{ExistingDevice, LinkingOffer, OwnDevice},
    port::LinkingNode,
};

async fn probe<N: LinkingNode>(
    device: &mut ExistingDevice,
    offer: LinkingOffer<N>,
    authorization: UserAuthorization,
    profile: &Profile,
    own: &OwnDevice<'_>,
) {
    let _ = device
        .send(offer, authorization, profile, own, Vec::new())
        .await;
}

async fn probe_from_the_profile<N: LinkingNode>(
    profile: &Profile,
    offer: LinkingOffer<N>,
    authorization: UserAuthorization,
) {
    let _ = profile.send_linking(offer, authorization).await;
}

fn main() {}
