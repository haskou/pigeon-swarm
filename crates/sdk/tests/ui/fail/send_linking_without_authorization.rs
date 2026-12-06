// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::send_linking` (E9, the provisioning of the seed) needs the
//! `UserAuthorization` of the password confirmation: the call without it does not
//! compile (spec section 3.2).
use pigeon_sdk::{Profile, linking::ConfirmedOffer, port::LinkingNode};

async fn probe<N: LinkingNode>(profile: &Profile, offer: ConfirmedOffer<N>) {
    let _ = profile.send_linking(offer).await;
}

fn main() {}
