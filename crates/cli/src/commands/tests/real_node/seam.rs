// SPDX-License-Identifier: AGPL-3.0-only
//! G4 of the ruling RULING PS-1439 (card PS-1439, a T card of PS-1438): the seam
//! between the SDK and the texts of the CLI. `revoke_device::publish` and the
//! handler of `publish-device-list` take the connected directory, and map the
//! kept fact of the SDK error into the `CommandError` that picks the text
//! (spec section 3.2, "A revocation that no node confirmed"). The state here is
//! made with a real node, a real profile and the authorization of another
//! profile (another account), which the gate of the SDK refuses before it keeps
//! anything: the kept fact is false for every one of these calls.
//!
//! The same calls with a publish that never reaches the node (kept true) need a
//! wrapper of the connection, which the `cli` crate cannot write: the types of
//! the directory request are in `pigeon-net`, which no front end depends on
//! (ADR 0004). That half is open on the card.

use pigeon_sdk::{Libp2pConnector, directory::DirectoryClient, port::DirectoryConnector as _};

use super::*;
use crate::{
    commands::{
        publish_device_list::publish as publish_list,
        revoke_device::{publish, resolve::resolve},
    },
    notice_support::{
        account_with_a_second_device, observe_own_list, second_device_id, unpublished_profile,
    },
};

/// G4b, sibling: behind the authorization of another profile the revocation of
/// a sibling is refused by the gate of the SDK, nothing is kept, and the error
/// the CLI shows is the not-kept one. Kills: a kept flag that is constant true,
/// a kept flag read from the variant, the two branches swapped.
#[test]
fn a_sibling_revocation_behind_another_profiles_authorization_is_not_kept() {
    let fixture = account_with_a_second_device();
    let (profile, _events) = observe_own_list(&fixture);
    let (_folder, foreign) = unpublished_profile();
    let authorization = foreign
        .authorize(crate::notice_support::PASSWORD.as_bytes())
        .unwrap();
    let rows = profile.own_device_rows().unwrap();
    let device = pigeon_sdk::DeviceId::new(second_device_id(&fixture)).unwrap();
    let target = resolve(&rows, device).unwrap();

    let result = run(async {
        let mut directory = DirectoryClient::new(
            Libp2pConnector
                .connect_directory(&fixture.address)
                .await
                .unwrap(),
        );
        publish(&profile, authorization, &mut directory, &target).await
    });

    assert!(
        matches!(
            result,
            Err(CommandError::RevocationNotPublished {
                device,
                kept: false
            }) if device == device_number(&target)
        ),
        "{result:?}"
    );
}

/// G4b, own key: the same for this device's own key (the own text).
#[test]
fn an_own_revocation_behind_another_profiles_authorization_is_not_kept() {
    let fixture = account_with_a_second_device();
    let (profile, _events) = observe_own_list(&fixture);
    let (_folder, foreign) = unpublished_profile();
    let authorization = foreign
        .authorize(crate::notice_support::PASSWORD.as_bytes())
        .unwrap();
    let rows = profile.own_device_rows().unwrap();
    let own = rows.iter().find(|row| row.is_this_device()).unwrap();
    let target = resolve(&rows, own.device_id()).unwrap();

    let result = run(async {
        let mut directory = DirectoryClient::new(
            Libp2pConnector
                .connect_directory(&fixture.address)
                .await
                .unwrap(),
        );
        publish(&profile, authorization, &mut directory, &target).await
    });

    assert!(
        matches!(
            result,
            Err(CommandError::OwnRevocationNotPublished {
                device,
                kept: false
            }) if device == device_number(&target)
        ),
        "{result:?}"
    );
}

/// G4c, not kept: the handler of `publish-device-list` behind the authorization
/// of another profile gives the not-kept error. Kills: a kept flag that is
/// constant true, the two branches swapped.
#[test]
fn a_device_list_publication_behind_another_profiles_authorization_is_not_kept() {
    let fixture = account_with_a_second_device();
    let (profile, _events) = observe_own_list(&fixture);
    let (_folder, foreign) = unpublished_profile();
    let authorization = foreign
        .authorize(crate::notice_support::PASSWORD.as_bytes())
        .unwrap();

    let result = run(async {
        let mut directory = DirectoryClient::new(
            Libp2pConnector
                .connect_directory(&fixture.address)
                .await
                .unwrap(),
        );
        publish_list(&profile, authorization, &mut directory).await
    });

    assert!(
        matches!(
            result,
            Err(CommandError::DeviceListNotPublished { kept: false })
        ),
        "{result:?}"
    );
}

/// The device id number of the row `target` names.
fn device_number(target: &crate::commands::revoke_device::resolve::Target<'_>) -> u8 {
    target.row.device_id().get()
}
