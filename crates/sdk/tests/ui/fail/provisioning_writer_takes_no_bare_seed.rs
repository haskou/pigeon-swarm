// SPDX-License-Identifier: AGPL-3.0-only
//! The provisioning writer takes the account of the existing device (`&OwnDevice`) and reads the
//! seed from it itself; a bare `&Seed` in its place does not compile (E0308). The probe names
//! `Seed` on purpose; the permitted call is in `tests/ui/pass/the_permitted_shapes_compile.rs`.
use pigeon_crypto::seed::Seed;
use pigeon_sdk::{
    Profile, UserAuthorization,
    linking::{ConfirmedOffer, ExistingDevice},
    port::LinkingNode,
};

async fn probe<N: LinkingNode>(
    device: &mut ExistingDevice,
    offer: ConfirmedOffer<N>,
    authorization: UserAuthorization,
    profile: &Profile,
    seed: &Seed,
) {
    let _ = device
        .send(offer, authorization, profile, seed, Vec::new())
        .await;
}

fn main() {}
