// SPDX-License-Identifier: AGPL-3.0-only
//! Real accounts in every state a first publication can leave, made by the
//! account library in a folder of the test.
//!
//! No state is written by hand: the account that a node confirmed was
//! published and read back, and the one that no node confirmed lost its node
//! in the middle of a publication ([`MemoryDirectories`]). The device that was
//! removed signed its own removal, as the account library makes it.

use std::path::Path;

use pigeon_client::backend::sdk_first_run::PROFILE_DATABASE_FILE;
use pigeon_client::port::first_run::{LowerTierChoice, Tier};
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{
    Confirmation, DeviceAuthPublicKey, DeviceIdentity, PublishRequest, begin_identity,
    directory::DirectoryClient,
    new_device_draft::ProfileEnvironment,
    port::DirectoryConnector as _,
    profile::{FirstRunChoice, ProtectionLevel},
};

use super::directory::{Answers, FIRST_PUBLICATION_REQUESTS, MemoryDirectories};

/// How many characters of the shown seed one group takes: four characters and
/// their check letter.
const GROUP_CHARACTERS: usize = 5;

/// How far the first publication of an account came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reached {
    /// The account was made and nothing was signed for it.
    NeverSigned,
    /// The first records are signed and kept, and the node was silent after
    /// it answered this many requests.
    NotConfirmed {
        /// The requests that were answered: fewer than a whole publication.
        answered: usize,
    },
    /// The node took the records and served them back.
    Confirmed,
}

/// Makes an account in `dir` under `password`, with a publication to `node`
/// that comes as far as `reached`, and closes it. Gives its protection.
pub async fn make(
    dir: &Path,
    password: &str,
    choice: LowerTierChoice,
    node: &str,
    reached: Reached,
) -> Tier {
    let mut identity = create(dir, password, choice);
    match reached {
        Reached::NeverSigned => assert!(identity.can_sign_first_records()),
        Reached::NotConfirmed { answered } => {
            assert!(answered < FIRST_PUBLICATION_REQUESTS, "{answered}");
            let directories = MemoryDirectories::new(Answers::SilentAfter(answered));
            assert!(
                !publish(&mut identity, &directories, node).await,
                "a silent node confirmed the account"
            );
            assert!(!identity.can_sign_first_records(), "nothing was signed");
        }
        Reached::Confirmed => {
            let directories = MemoryDirectories::new(Answers::All);
            assert!(
                publish(&mut identity, &directories, node).await,
                "the account was not published"
            );
        }
    }
    match identity.key_protection().level() {
        ProtectionLevel::Hardware => Tier::Hardware,
        ProtectionLevel::SystemLogin => Tier::SystemLogin,
        ProtectionLevel::PasswordOnly => Tier::PasswordOnly,
        _ => Tier::Unrecognised,
    }
}

/// Makes an account in `dir` under `password` that a node confirmed, removes
/// its only device from it, and closes it. The device removed itself, so its
/// profile holds no pending notice about the removal.
pub async fn make_removed(dir: &Path, password: &str, choice: LowerTierChoice, node: &str) {
    let mut identity = create(dir, password, choice);
    let directories = MemoryDirectories::new(Answers::All);
    assert!(
        publish(&mut identity, &directories, node).await,
        "the account was not published"
    );
    let Ok(Some(records)) = identity.published_records() else {
        panic!("the records of the account are not kept");
    };
    let active = records.device_list().devices().active();
    let [(_, own)] = active.as_slice() else {
        panic!("the account has {} devices", active.len());
    };
    let Ok(authorization) = identity.authorize(password.as_bytes()) else {
        panic!("the password does not authorize the removal");
    };
    let Ok(connection) = directories
        .connect_directory(pigeon_sdk::port::NetworkEntry::public(), node)
        .await
    else {
        panic!("no connection to the directory");
    };
    let mut directory = DirectoryClient::new(connection);
    // The removal is kept before it leaves, so it holds here whatever the directory answers.
    let removed = identity
        .publish_device_revocation(authorization, &mut directory, own)
        .await;
    if let Err(error) = removed {
        assert!(error.kept(), "the removal was not kept: {error}");
    }
}

/// The first device of an account that a node confirmed. Its profile is open.
pub struct FirstDevice {
    identity: DeviceIdentity,
    /// The seed as a person writes it down.
    pub seed: String,
}

impl FirstDevice {
    /// Makes the account in `dir` and publishes it to `node` through
    /// `directories`.
    pub async fn make(
        dir: &Path,
        password: &str,
        choice: LowerTierChoice,
        node: &str,
        directories: &MemoryDirectories,
    ) -> Self {
        let (mut identity, seed) = create_with_seed(dir, password, choice);
        assert!(
            publish(&mut identity, directories, node).await,
            "the account was not published"
        );
        Self { identity, seed }
    }

    /// Removes every other device that `directories` lists, as the user does it
    /// on this device.
    pub async fn remove_the_others(
        &self,
        password: &str,
        node: &str,
        directories: &MemoryDirectories,
    ) {
        let Ok(Some(records)) = self.identity.published_records() else {
            panic!("the records of the account are not kept");
        };
        let own: Vec<Vec<u8>> = records
            .device_list()
            .devices()
            .active()
            .iter()
            .map(|(_, key)| key.serialize().to_vec())
            .collect();
        for listed in directories.listed_keys() {
            if own.contains(&listed) {
                continue;
            }
            let Ok(key) = DeviceAuthPublicKey::from_serialized(&listed) else {
                panic!("the listed key is no key of a device");
            };
            let Ok(authorization) = self.identity.authorize(password.as_bytes()) else {
                panic!("the password does not authorize the removal");
            };
            let Ok(connection) = directories
                .connect_directory(pigeon_sdk::port::NetworkEntry::public(), node)
                .await
            else {
                panic!("no connection to the directory");
            };
            let mut directory = DirectoryClient::new(connection);
            let removed = self
                .identity
                .publish_device_revocation(authorization, &mut directory, &key)
                .await;
            match removed {
                Ok(revoked) => assert!(revoked.published),
                Err(error) => panic!("the device was not removed: {error}"),
            }
        }
    }
}

/// A new account in `dir`, as [`create_with_seed`] makes it.
fn create(dir: &Path, password: &str, choice: LowerTierChoice) -> DeviceIdentity {
    create_with_seed(dir, password, choice).0
}

/// A new account in `dir` and its written seed: its seed is shown, one group is given back, and the
/// profile is made without a key store, so it leaves no item in the one of the
/// user.
fn create_with_seed(
    dir: &Path,
    password: &str,
    choice: LowerTierChoice,
) -> (DeviceIdentity, String) {
    let Ok(mut pending) = begin_identity() else {
        panic!("no seed was made");
    };
    let start = pending.confirmation_group() * GROUP_CHARACTERS;
    let Ok(shown) = pending.expose_for_display(str::to_owned) else {
        panic!("the seed was not shown");
    };
    let answer = shown[start..start + GROUP_CHARACTERS].to_owned();
    let Ok(Confirmation::Confirmed(confirmed)) = pending.confirm(&answer) else {
        panic!("the shown group did not match");
    };
    let choice = match choice {
        LowerTierChoice::FollowSelection => FirstRunChoice::FollowSelection,
        LowerTierChoice::PasswordOnlyIfStoreCannotAnswer => {
            FirstRunChoice::PasswordOnlyIfStoreCannotAnswer
        }
    };
    match confirmed.open_profile_in(
        &dir.join(PROFILE_DATABASE_FILE),
        password.as_bytes(),
        &ProfileEnvironment::for_open()
            .without_key_store()
            .with_first_run_choice(choice),
    ) {
        Ok(identity) => (identity, shown),
        Err(error) => panic!("no profile was made: {error}"),
    }
}

/// Publishes `identity` to `node` through `directories`, with one one-time
/// prekey. Whether the library calls it published.
async fn publish(
    identity: &mut DeviceIdentity,
    directories: &MemoryDirectories,
    node: &str,
) -> bool {
    let request = PublishRequest {
        node_address: node.to_owned(),
        networks: vec![b"public".to_vec()],
        one_time_prekeys: 1,
    };
    identity
        .publish(directories, &request, &SystemClock)
        .await
        .is_ok()
}
