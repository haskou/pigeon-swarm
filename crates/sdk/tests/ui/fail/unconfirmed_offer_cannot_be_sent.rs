// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::send_linking` takes a `ConfirmedOffer`: an offer the user has not
//! confirmed (`LinkingOffer`) is a mismatched type, so no account is sent to a code
//! before the comparison of the check code (spec section 3.2, step 2; section 3.8.6,
//! E8).
use pigeon_sdk::{Profile, UserAuthorization, linking::LinkingOffer, port::LinkingNode};

async fn probe<N: LinkingNode>(
    profile: &Profile,
    offer: LinkingOffer<N>,
    authorization: UserAuthorization,
) {
    let _ = profile.send_linking(offer, authorization).await;
}

fn main() {}
