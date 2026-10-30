// SPDX-License-Identifier: AGPL-3.0-only
//! The safety number of the new device against the one of the existing device
//! (ADR 0025 section 2.7, step E8).

use super::{LinkingState, Scene, scene};

#[tokio::test]
async fn the_new_device_shows_the_safety_number_the_existing_device_showed() {
    let mut scene = scene().await;
    assert!(
        scene.linking.safety_number().is_none(),
        "nothing before the acceptance"
    );
    let shown = scene.provision_from(&scene.existing).await;
    assert_eq!(scene.linking.poll().await, Ok(super::Watch::Accepted));
    let own = scene.linking.safety_number().expect("shown while accepted");
    assert_eq!(own.to_display_text(), shown);
    assert!(own.matches(&shown));
}

#[tokio::test]
async fn the_safety_numbers_of_two_different_new_devices_differ_and_do_not_match() {
    let mut first = Scene::accepted().await;
    let mut second = scene().await;
    let second_shown = second.provision_from(&second.existing).await;
    assert_eq!(second.linking.poll().await, Ok(super::Watch::Accepted));
    let first_number = first.linking.safety_number().expect("first");
    let second_number = second.linking.safety_number().expect("second");
    assert_ne!(first_number, second_number);
    assert!(
        !first_number.matches(&second_shown),
        "a number shown by the other account's device is a mismatch"
    );
    first.linking.cancel().await;
    assert_eq!(first.linking.state(), LinkingState::Over);
    assert!(
        first.linking.safety_number().is_none(),
        "nothing once wiped"
    );
}
