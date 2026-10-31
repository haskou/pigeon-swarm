// SPDX-License-Identifier: AGPL-3.0-only
//! `ExistingDevice::send` takes the profile of the sending device, whose
//! removed-state refusal it runs before anything is put (ADR 0027 section
//! 2.4): the call without it does not compile.
use pigeon_sdk::{
    UserAuthorization,
    linking::{ConfirmedOffer, ExistingDevice, OwnDevice},
    port::LinkingNode,
};

async fn probe<N: LinkingNode>(
    device: &mut ExistingDevice,
    offer: ConfirmedOffer<N>,
    authorization: UserAuthorization,
    own: &OwnDevice<'_>,
) {
    let _ = device.send(offer, authorization, own, Vec::new()).await;
}

fn main() {}
