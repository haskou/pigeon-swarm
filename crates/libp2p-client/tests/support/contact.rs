// SPDX-License-Identifier: AGPL-3.0-only
//! A contact of the messenger tests: a real account made the way F01 makes it (a
//! seed shown and confirmed, a profile with Argon2id at the test cost of ADR 0002
//! section 2.3, the records, the bundle and the one-time prekeys published to the
//! node), reopened with the password alone, with a mailbox in `public`.

use std::path::{Path, PathBuf};

use pigeon_core::account::Account;
use pigeon_crypto::{identity_records::AccountKeys, registration_id::RegistrationId};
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
    /// The account with its private keys, for the lists a test signs for it.
    pub account: Account,
    path: PathBuf,
    _directory: tempfile::TempDir,
}

impl Contact {
    /// A new account created and published at `address` the way F01 does,
    /// then reopened with its password alone, with a mailbox in `public`.
    pub async fn published_at(address: &str) -> Self {
        Self::published_in(address, &[NETWORK]).await
    }

    /// As [`Contact::published_at`], with a document that lists `networks`: the records go to the
    /// public network of the node.
    pub async fn published_in(address: &str, networks: &[&[u8]]) -> Self {
        let (confirmed, seed) = confirm_new_identity();
        let account =
            Account::from_seed_bytes(seed.canonical.as_bytes(), RegistrationId::generate())
                .unwrap();
        let keys = account.keys().unwrap().clone();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let mut identity = confirmed
            .open_profile_in(&path, PASSWORD.as_bytes(), &test_cost_environment())
            .unwrap();
        identity
            .publish(
                &super::connector(),
                &PublishRequest {
                    node_address: address.to_owned(),
                    networks: networks.iter().map(|id| id.to_vec()).collect(),
                    one_time_prekeys: 3,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        drop(identity);
        Self::reopened(&path, directory, keys, account)
    }

    fn reopened(
        path: &Path,
        directory: tempfile::TempDir,
        keys: AccountKeys,
        account: Account,
    ) -> Self {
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
            account,
            path: path.to_owned(),
            _directory: directory,
        }
    }

    /// Opens the profile file again, the way the next run does: nothing but the file survives.
    /// The old profile is dropped first, so the file is free to open; the caller drops what
    /// borrows it before.
    pub fn reopen(self) -> Self {
        let Self {
            profile,
            account_id,
            keys,
            device,
            account,
            path,
            _directory: directory,
        } = self;
        drop(profile);
        let profile =
            Profile::open_existing_in(&path, PASSWORD.as_bytes(), &test_cost_environment())
                .unwrap();
        Self {
            profile,
            account_id,
            keys,
            device,
            account,
            path,
            _directory: directory,
        }
    }
}
