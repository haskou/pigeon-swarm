// SPDX-License-Identifier: AGPL-3.0-only
//! One grant sealed for one sibling, for the unit tests. The product seals for every sibling of a
//! list it fetched once (`Profile::sibling_step`).

use std::sync::Arc;

use pigeon_crypto::{clock::Clock, error::DirectoryError, write_grant::WriteGrant};

use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::SdkError,
    identifiers::DeviceId as SdkDeviceId,
    port::DirectoryNode,
    profile::Profile,
    profile::sessions::device_send::{ServedHolder, SiblingMessage},
    size_class::SizeClass as SdkSizeClass,
};

impl Profile {
    /// Seals the one-entry grant batch of `grant` (a grant of this device's own
    /// mailbox) for device `device_id` of the own account and stores the
    /// session's new state (module documentation); returns the blob, of size
    /// class `class`. The entry names this device: the sealer builds it from the
    /// own account and the own device key, and no text goes with it.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device, also when the list
    /// this call fetches shows it removed, and when a removal is committed
    /// before the session record; [`SdkError::PeerBundle`] with
    /// `DeviceNotActive` when the served list names no active holder of the id,
    /// or its holder is a key the own lists hold as revoked;
    /// [`SdkError::PeerRecord`] for a served list that does not verify;
    /// [`SdkError::OwnRecordsNotPublished`]; [`SdkError::OwnRecordInvalid`]
    /// with `InvalidJoinState` while the own list is not settled (before any
    /// request); the errors of the fetches and of the observation step;
    /// [`SdkError::Core`] when the message does not seal;
    /// [`SdkError::Store`] with `SessionRecordChanged` when the record kept
    /// moving under every attempt.
    pub(crate) async fn seal_grant_for_sibling<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        device_id: SdkDeviceId,
        grant: &WriteGrant,
        class: SdkSizeClass,
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        let device_id = device_id.to_crypto();
        let message = SiblingMessage {
            grant,
            used: &self.use_for_tests(b"public"),
            class: class.to_core(),
        };
        let account = account.account();
        let _ = self.refuse_sending_when_removed()?;
        let own_records = self.sibling_records()?;
        let list = self.served_own_list(account, directory).await?;
        let holder = self
            .own_holder_in(list.list(), device_id)?
            .ok_or(DirectoryError::DeviceNotActive)?;
        self.seal_grant_to_holder(
            account,
            directory,
            ServedHolder {
                holder,
                list: &list,
            },
            message,
            &own_records,
            &clock,
        )
        .await
    }
}
