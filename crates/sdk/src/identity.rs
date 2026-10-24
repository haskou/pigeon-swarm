// SPDX-License-Identifier: AGPL-3.0-only
//! Creating an identity and publishing it on a node (flow F01; spec sections
//! 3.1, 3.2 and 3.5).
//!
//! Two steps, in this order:
//!
//! 1. [`begin_identity`] makes a seed. The client shows it **once**
//!    ([`PendingIdentity::expose_for_display`]) and asks the user to retype the
//!    display group named by [`PendingIdentity::confirmation_group`]
//!    ([`PendingIdentity::confirm`]). A wrong answer discards the seed: the
//!    client begins again with a new one (ADR 0001 section 2.5). This module
//!    only moves the `PendingSeed`; it never reads, copies, stores or logs the
//!    text the client's closure receives.
//! 2. [`DeviceIdentity::publish`] signs the first `IdentityDoc`, the first
//!    `DeviceList` that lists this device, the device bundle and a batch of
//!    one-time prekeys, and sends them to a node in the order the node accepts
//!    them (ADR 0014 section 2.4). It then reads the two records back to check
//!    that the node serves what it was given.
//!
//! This device keeps no profile yet, so nothing here is written to disk: the
//! private halves of the prekeys are returned in [`Published`] for the caller
//! to keep or drop (the profile card, PS-392, persists them).

use pigeon_core::{
    account::Account,
    registration::{
        FIRST_VERSION, FirstRecords, first_records, network_ids, one_time_prekey_batch,
    },
};
use pigeon_crypto::{
    clock::Clock,
    creation::{self, PendingSeed},
    device_auth::DeviceAuthKey,
    error::ConfirmError,
    prekeys::PrivatePrekeys,
    registration_id::RegistrationId,
};
use pigeon_net::directory::RecordKind;

use crate::{
    directory::DirectoryClient,
    error::SdkError,
    port::{DirectoryConnector, DirectoryNode},
};

/// A seed that was made and not yet confirmed by the user.
pub struct PendingIdentity {
    seed: PendingSeed,
}

/// Makes a new seed for a new account (spec section 3.5).
///
/// # Errors
/// [`SdkError::Crypto`] if the seed cannot be made.
pub fn begin_identity() -> Result<PendingIdentity, SdkError> {
    Ok(PendingIdentity {
        seed: creation::begin()?,
    })
}

/// What the user's answer to the confirmation did.
pub enum Confirmation {
    /// The answer was the asked group: the seed is confirmed and the device
    /// identity exists.
    Confirmed(Box<DeviceIdentity>),
    /// The answer was not the asked group. The seed is wiped; begin again.
    WrongAnswer,
}

impl PendingIdentity {
    /// Shows the seed once: calls `show` with its 64 canonical characters and
    /// returns what it returns. The closure belongs to the client; it must not
    /// store, copy or log the text (ADR 0001 section 2.5).
    ///
    /// # Errors
    /// [`SdkError::SeedAlreadyDisplayed`] on every call after the first.
    pub fn expose_for_display<R>(&mut self, show: impl FnOnce(&str) -> R) -> Result<R, SdkError> {
        Ok(self.seed.expose_for_display(show)?)
    }

    /// The 0-based index of the display group the user must retype. It says
    /// where to look, not what is there.
    #[must_use]
    pub fn confirmation_group(&self) -> usize {
        self.seed.confirmation_group()
    }

    /// Checks the user's retyped group. A wrong answer consumes the seed.
    ///
    /// # Errors
    /// [`SdkError::SeedConfirmation`] if the seed was never displayed;
    /// [`SdkError::Crypto`] if the device keys cannot be made.
    pub fn confirm(self, answer: &str) -> Result<Confirmation, SdkError> {
        match self.seed.confirm(answer) {
            Ok(seed) => {
                let account = Account::from_confirmed_seed(seed, RegistrationId::generate())?;
                let device_key = DeviceAuthKey::generate()?;
                Ok(Confirmation::Confirmed(Box::new(DeviceIdentity {
                    account,
                    device_key,
                })))
            }
            Err(ConfirmError::Mismatch) => Ok(Confirmation::WrongAnswer),
            Err(error) => Err(error.into()),
        }
    }
}

/// The identity of this device: the account (seed, device id, registration id)
/// and the device authentication key. No `Debug`, `Clone` or `Serialize`.
pub struct DeviceIdentity {
    account: Account,
    device_key: DeviceAuthKey,
}

/// Where and what to publish.
#[derive(Debug, Clone)]
pub struct PublishRequest {
    /// The node: a multiaddr ending in `/p2p/<peer-id>`.
    pub node_address: String,
    /// The networks the `IdentityDoc` lists, each a network id of 1 to 255 bytes.
    pub networks: Vec<Vec<u8>>,
    /// How many one-time prekeys to publish (0 to 100, one batch).
    pub one_time_prekeys: usize,
}

/// What a node took, and what the device must keep. No `Debug`, `Clone` or
/// `Serialize`: the private prekeys are secrets.
pub struct Published {
    /// The account the records belong to (public).
    pub account_id: [u8; 32],
    /// One-time prekeys now in the pool of the device on that node.
    pub one_time_prekeys_stored: u32,
    /// One-time prekeys of the batch that the node did not add.
    pub one_time_prekeys_rejected: u32,
    /// The private halves of the published prekeys.
    pub private_prekeys: PrivatePrekeys,
}

impl DeviceIdentity {
    /// The public account id.
    ///
    /// # Errors
    /// [`SdkError::Crypto`] if the identity key cannot be derived.
    pub fn account_id(&self) -> Result<[u8; 32], SdkError> {
        Ok(*self.account.account_id()?.as_bytes())
    }

    /// Opens a connection to `request.node_address` and publishes through it
    /// ([`publish_through`](Self::publish_through)).
    ///
    /// # Errors
    /// [`SdkError`] when the node cannot be reached, refuses a record, or does
    /// not serve the records back.
    pub async fn publish<C: DirectoryConnector>(
        &self,
        connector: &C,
        request: &PublishRequest,
        clock: &dyn Clock,
    ) -> Result<Published, SdkError> {
        let node = connector.connect_directory(&request.node_address).await?;
        self.publish_through(&mut DirectoryClient::new(node), request, clock)
            .await
    }

    /// Publishes the first `IdentityDoc`, `DeviceList`, bundle and one-time
    /// prekeys through `directory`, then reads the two records back.
    ///
    /// # Errors
    /// [`SdkError::Core`] if a record cannot be built, [`SdkError::Transport`]
    /// if the node refuses or fails, [`SdkError::NotServedBack`] if a record
    /// read back differs from the one published.
    pub async fn publish_through<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        request: &PublishRequest,
        clock: &dyn Clock,
    ) -> Result<Published, SdkError> {
        let networks = network_ids(&request.networks)?;
        let FirstRecords {
            identity_doc,
            device_list,
            device_bundle,
            mut private_prekeys,
        } = first_records(&self.account, &self.device_key, networks, clock)?;
        let batch = one_time_prekey_batch(
            &self.account,
            &self.device_key,
            &mut private_prekeys,
            &directory.node_peer_id(),
            FIRST_VERSION,
            request.one_time_prekeys,
        )?;
        let account_id = self.account_id()?;

        // The order of ADR 0014 section 2.4: the bundle and the prekeys are
        // accepted only after a `DeviceList` that lists the device.
        directory
            .publish_record(RecordKind::IdentityDoc, identity_doc.clone())
            .await?;
        directory
            .publish_record(RecordKind::DeviceList, device_list.clone())
            .await?;
        directory.publish_bundle(device_bundle).await?;
        let receipt = directory.publish_prekeys(batch).await?;

        for (kind, published) in [
            (RecordKind::IdentityDoc, identity_doc),
            (RecordKind::DeviceList, device_list),
        ] {
            if directory.fetch_record(kind, account_id).await? != published {
                return Err(SdkError::NotServedBack);
            }
        }
        Ok(Published {
            account_id,
            one_time_prekeys_stored: receipt.stored,
            one_time_prekeys_rejected: receipt.rejected,
            private_prekeys,
        })
    }
}

#[cfg(test)]
mod tests;
