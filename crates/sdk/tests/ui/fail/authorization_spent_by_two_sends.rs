// SPDX-License-Identifier: AGPL-3.0-only
//! One confirmation serves one operation: sending the account to two devices with
//! the same `UserAuthorization` uses a moved value.
use pigeon_sdk::{Profile, UserAuthorization, linking::ConfirmedOffer, port::LinkingNode};

async fn probe<N: LinkingNode>(
    profile: &Profile,
    (first, second): (ConfirmedOffer<N>, ConfirmedOffer<N>),
    authorization: UserAuthorization,
) {
    let _ = profile.send_linking(first, authorization).await;
    let _ = profile.send_linking(second, authorization).await;
}

fn main() {}
