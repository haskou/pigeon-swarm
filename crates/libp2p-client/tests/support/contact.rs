// SPDX-License-Identifier: AGPL-3.0-only
//! A contact of the messenger tests: a real account made the way F01 makes it (a
//! seed shown and confirmed, a profile with Argon2id at the test cost of ADR 0002
//! section 2.3, the records, the bundle and the one-time prekeys published to the
//! node), reopened with the password alone, with a mailbox in `public`.

use std::path::Path;

use pigeon_core::account::Account;
use pigeon_crypto::{identity_records::AccountKeys, registration_id::RegistrationId};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{AccountId, Profile, PublishRequest};

use super::{displayed_seed::confirm_new_identity, networks::network, test_cost_environment};

const NETWORK: &[u8] = b"public";
const PASSWORD: &str = "contact test password";

/// One account's first device, a contact of the other: its profile and its ids.
pub struct Contact {
    pub profile: Profile,
    pub account_id: AccountId,
    /// The public keys of the account in the form the lower crates take.
    pub keys: AccountKeys,
    pub device: pigeon_sdk::DeviceId,
    _directory: tempfile::TempDir,
}

impl Contact {
    /// A new account created and published at `address` the way F01 does,
    /// then reopened with its password alone, with a mailbox in `public`.
    pub async fn published_at(address: &str) -> Self {
        let (confirmed, seed) = confirm_new_identity();
        let keys = Account::from_seed_bytes(seed.canonical.as_bytes(), RegistrationId::generate())
            .unwrap()
            .keys()
            .unwrap()
            .clone();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let identity = confirmed
            .open_profile_in(&path, PASSWORD.as_bytes(), &test_cost_environment())
            .unwrap();
        identity
            .publish(
                &Libp2pConnector,
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: vec![NETWORK.to_vec()],
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        Self::reopened(&path, directory, keys)
    }

    fn reopened(path: &Path, directory: tempfile::TempDir, keys: AccountKeys) -> Self {
        let profile =
            Profile::open_existing_in(path, PASSWORD.as_bytes(), &test_cost_environment()).unwrap();
        let account_id = profile.device_account().unwrap().account_id().unwrap();
        let device = profile.device_id();
        profile
            .create_mailbox_for_test(&network(), &SystemClock)
            .unwrap();
        Self {
            profile,
            account_id,
            keys,
            device,
            _directory: directory,
        }
    }
}
