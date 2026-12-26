// SPDX-License-Identifier: AGPL-3.0-only
//! The seam between the SDK and the texts of the CLI. `revoke_device::publish` takes the
//! connector and the handler of `publish-device-list` the connected directory, and both map the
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

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_sdk::{
    DeviceId, OwnDeviceEvents, OwnDeviceRow, Profile, UserAuthorization,
    directory::DirectoryClient, port::DirectoryConnector,
};

use super::*;
use crate::{
    commands::{
        publish_device_list::publish as publish_list,
        revoke_device::{publish, resolve::resolve},
    },
    notice_support::{
        Fixture, PASSWORD, account_with_a_second_device, observe_own_list, second_device_id,
        unpublished_profile,
    },
};

/// The first device of an account of two devices, which has read the served
/// list, and the authorization of another profile (another account), which the
/// gate of the SDK refuses before it keeps anything.
struct BehindAnotherProfile {
    fixture: Fixture,
    profile: Profile,
    authorization: UserAuthorization,
    _foreign_folder: tempfile::TempDir,
    _events: OwnDeviceEvents,
}

impl BehindAnotherProfile {
    fn new() -> Self {
        let fixture = account_with_a_second_device();
        let (profile, events) = observe_own_list(&fixture);
        let (folder, foreign) = unpublished_profile();
        let authorization = foreign.authorize(PASSWORD.as_bytes()).unwrap();
        Self {
            fixture,
            profile,
            authorization,
            _foreign_folder: folder,
            _events: events,
        }
    }
}

/// The directory of the node at `address`, connected.
async fn directory_at(
    address: &str,
) -> DirectoryClient<<Libp2pConnector as DirectoryConnector>::Node> {
    DirectoryClient::new(
        crate::notice_support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await
            .unwrap(),
    )
}

/// Revokes the device `pick` chooses behind the authorization of another
/// profile, and returns what `publish` returned and the device number of its
/// target.
fn revoke_behind_another_profile(
    pick: impl FnOnce(&BehindAnotherProfile, &[OwnDeviceRow]) -> DeviceId,
) -> (Result<(), CommandError>, u8) {
    let scene = BehindAnotherProfile::new();
    let rows = scene.profile.own_device_rows().unwrap();
    let target = resolve(&rows, pick(&scene, &rows)).unwrap();
    let number = device_number(&target);
    let result = block_on(async {
        let connector = crate::notice_support::connector();
        let node = &scene.fixture.address;
        publish(
            &scene.profile,
            scene.authorization,
            &connector,
            node,
            &target,
        )
        .await
    });
    (result.map(|_revoked| ()), number)
}

/// G4b, sibling: the gate of the SDK refuses the revocation of a sibling, nothing
/// is kept, and the error the CLI shows is the not-kept one. Kills: a kept flag
/// that is constant true, a kept flag read from the variant, the two branches
/// swapped.
#[test]
fn a_sibling_revocation_behind_another_profiles_authorization_is_not_kept() {
    let (result, number) = revoke_behind_another_profile(|scene, _| {
        DeviceId::new(second_device_id(&scene.fixture)).unwrap()
    });

    assert!(
        matches!(
            result,
            Err(CommandError::RevocationNotPublished { device, kept: false }) if device == number
        ),
        "{result:?}"
    );
}

/// G4b, own key: the same for this device's own key (the own text).
#[test]
fn an_own_revocation_behind_another_profiles_authorization_is_not_kept() {
    let (result, number) = revoke_behind_another_profile(|_, rows| {
        rows.iter()
            .find(|row| row.is_this_device())
            .unwrap()
            .device_id()
    });

    assert!(
        matches!(
            result,
            Err(CommandError::OwnRevocationNotPublished { device, kept: false })
                if device == number
        ),
        "{result:?}"
    );
}

/// G4c, not kept: the handler of `publish-device-list` behind the authorization
/// of another profile gives the not-kept error. Kills: a kept flag that is
/// constant true, the two branches swapped.
#[test]
fn a_device_list_publication_behind_another_profiles_authorization_is_not_kept() {
    let scene = BehindAnotherProfile::new();

    let result = block_on(async {
        let mut directory = directory_at(&scene.fixture.address).await;
        publish_list(&scene.profile, scene.authorization, &mut directory).await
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
