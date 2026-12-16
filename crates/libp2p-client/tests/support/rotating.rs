// SPDX-License-Identifier: AGPL-3.0-only
//! The rotating device of the rotation tests: a new account published at a node
//! the way flow F01 makes it, reopened with its password on a wall clock the
//! test moves, with a mailbox in `public` and the account keys (from the seed
//! it was shown) to sign the own lists of the test.

use std::time::Duration;

use pigeon_core::account::Account;
use pigeon_crypto::{
    device::DeviceId, identity_records::device_list::DeviceSet, registration_id::RegistrationId,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_sdk::{AccountId, DeviceAccount, Profile, PublishRequest};
use pigeon_store::own_mailboxes::OwnMailbox;

use super::{
    displayed_seed::confirm_new_identity,
    ids::{lower_devices, sdk_account},
    networks::network,
    publish_and_observe, test_cost_environment,
};

/// Past every deadline the delay setting can draw (spec section 4.5.7: 48 h at
/// most).
pub const PAST_EVERY_DEADLINE: Duration = Duration::from_hours(49);

/// The device and the clock that moves its wall time.
pub struct Rotating {
    pub profile: Profile,
    pub handle: DeviceAccount,
    pub account: Account,
    pub account_id: AccountId,
    pub clock: ManualClock,
    password: &'static str,
    directory: tempfile::TempDir,
}

impl Rotating {
    /// A new account published at `address`, its profile protected by
    /// `password`.
    pub async fn published_at(address: &str, password: &'static str) -> Self {
        let (confirmed, texts) = confirm_new_identity();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let mut identity = confirmed
            .open_profile_in(&path, password.as_bytes(), &test_cost_environment())
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![network().as_bytes().to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        let clock = ManualClock::at_unix_secs(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
        let environment = test_cost_environment().with_wall_clock(clock.wall_clock());
        let profile = Profile::open_existing_in(&path, password.as_bytes(), &environment).unwrap();
        profile
            .create_mailbox_for_test(&network(), &SystemClock)
            .unwrap();
        let handle = profile.device_account().unwrap();
        let account =
            Account::from_seed_bytes(texts.canonical.as_bytes(), RegistrationId::generate())
                .unwrap();
        let account_id = sdk_account(&account);
        Self {
            profile,
            handle,
            account,
            account_id,
            clock,
            password,
            directory,
        }
    }

    /// The mailbox of this device in `public`.
    pub fn mailbox(&self) -> OwnMailbox {
        self.profile.mailbox_for_test(&network()).unwrap().unwrap()
    }

    /// Publishes the own list at `version` listing `devices` and lets this
    /// device observe it as a node serves it.
    pub async fn publish_and_observe(&self, address: &str, version: u64, devices: &DeviceSet) {
        publish_and_observe(
            &self.profile,
            &self.account,
            &self.account_id,
            address,
            version,
            devices,
        )
        .await;
    }

    /// A device with id `device_id` is listed and then revoked, both seen by
    /// this device: the observation draws the pending mark of the rotation.
    pub async fn revoke_a_listed_device(&self, address: &str, device_id: u8) {
        let published = self
            .profile
            .published_records(&self.account_id)
            .unwrap()
            .expect("published records");
        let version = published.device_list().version();
        let mut devices = lower_devices(published.kept_list(), &self.account);
        let listed = pigeon_crypto::mothers::device_auth_public_key();
        devices
            .add(DeviceId::new(device_id).unwrap(), listed)
            .unwrap();
        self.publish_and_observe(address, version + 1, &devices)
            .await;
        devices.revoke(&listed).unwrap();
        self.publish_and_observe(address, version + 2, &devices)
            .await;
    }

    /// The next start of the application: the profile is closed and opened
    /// again from its file; nothing else survives.
    pub fn restart(self) -> Self {
        let Self {
            profile,
            handle,
            account,
            account_id,
            clock,
            password,
            directory,
        } = self;
        drop(profile);
        drop(handle);
        let environment = test_cost_environment().with_wall_clock(clock.wall_clock());
        let profile = Profile::open_existing_in(
            &directory.path().join("profile.db"),
            password.as_bytes(),
            &environment,
        )
        .unwrap();
        let handle = profile.device_account().unwrap();
        Self {
            profile,
            handle,
            account,
            account_id,
            clock,
            password,
            directory,
        }
    }
}
