// SPDX-License-Identifier: AGPL-3.0-only
//! `ExistingDevice::send` (E9, the provisioning of the seed) needs the
//! `UserAuthorization` of the password confirmation: the call without it does
//! not compile (card PS-401, spec section 3.2).
use pigeon_sdk::{
    Profile,
    linking::{ConfirmedOffer, ExistingDevice, OwnDevice},
    port::LinkingNode,
};

async fn probe<N: LinkingNode>(
    device: &mut ExistingDevice,
    offer: ConfirmedOffer<N>,
    profile: &Profile,
    own: &OwnDevice<'_>,
) {
    let _ = device.send(offer, profile, own, Vec::new()).await;
}

fn main() {}
