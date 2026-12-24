// SPDX-License-Identifier: AGPL-3.0-only
//! The rows that a revoked key of a contact left are swept while the owner thread has nothing to do
//! (ADR 0011 section 2.6 point 6.5): no send and no receive asks for it. Which rows go and what a
//! failure does is in `profile/sessions/first_message/tests/sessions/lazy_sweep`.

use pigeon_crypto::{device::DeviceId, mothers};

use super::{
    contact_list::{home_with, running},
    fixture::within,
};
use crate::test_profile_net::Peer;

const SEED_F: &[u8; 64] = &[b'3'; 64];

#[tokio::test]
async fn an_idle_handle_sweeps_the_rows_that_a_revoked_key_of_a_contact_left() {
    within(async {
        let mut left_over = String::new();
        let home = home_with(|profile| {
            let peer = Peer::new(SEED_F);
            let (mut devices, revoked) = (peer.first_devices(), mothers::device_auth_public_key());
            devices.add(DeviceId::new(9).unwrap(), revoked).unwrap();
            devices.revoke(&revoked).unwrap();
            profile
                .accept_contact_crypto(
                    &peer.account_id(),
                    &peer.identity_doc(),
                    &peer.device_list(1, &devices),
                )
                .unwrap();
            left_over = profile.plant_left_over_session_for_a_test(&peer.account_id(), &revoked);
        });

        // The handle answers a call before it sweeps, so how far it got when it closes is not
        // fixed: it is opened again until the row is gone, and the test ends at its patience.
        loop {
            let (handle, _script) = running(&home).await;
            handle.own_profile().await.unwrap();
            handle.close().await.unwrap();
            let profile = home.reopened().await;
            if profile.row_names_holding_for_a_test(&left_over).is_empty() {
                break;
            }
        }
    })
    .await;
}
