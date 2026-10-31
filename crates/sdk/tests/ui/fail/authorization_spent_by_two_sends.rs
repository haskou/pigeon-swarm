// SPDX-License-Identifier: AGPL-3.0-only
//! One confirmation serves one operation: sending the account to two devices
//! with the same `UserAuthorization` uses a moved value (card PS-401).
use pigeon_sdk::{
    Profile, UserAuthorization,
    linking::{ConfirmedOffer, ExistingDevice, OwnDevice},
    port::LinkingNode,
};

async fn probe<N: LinkingNode>(
    device: &mut ExistingDevice,
    (first, second): (ConfirmedOffer<N>, ConfirmedOffer<N>),
    authorization: UserAuthorization,
    profile: &Profile,
    own: &OwnDevice<'_>,
) {
    let _ = device.send(first, authorization, profile, own, Vec::new()).await;
    let _ = device.send(second, authorization, profile, own, Vec::new()).await;
}

fn main() {}
