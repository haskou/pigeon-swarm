// SPDX-License-Identifier: AGPL-3.0-only
//! The one fetch of the own `DeviceList` that a refused sibling message
//! triggers (spec section 3.10.4 point 4; card PS-1309), behind an object-safe
//! seam so that the receiver keeps its type parameters.
//!
//! The fetch is a learning exit ([`ServedDeviceList::observe_to_learn`]): the
//! served bytes go through the observation step and, when the rule of the
//! profile allows it, the held own list adopts them. The receiver decides when
//! to ask (once per profile open); this module only asks.
//!
//! [`ServedDeviceList::observe_to_learn`]: crate::directory::ServedDeviceList::observe_to_learn

use std::{future::Future, pin::Pin};

use pigeon_core::account::Account;

use crate::{directory::DirectoryClient, error::SdkError, port::DirectoryNode, profile::Profile};

/// A class N directory connection that can fetch the own `DeviceList` and learn
/// from it.
pub(crate) trait OwnListLearner {
    /// Fetches the own `DeviceList` of `profile` on this connection and
    /// observes it as a learning exit.
    ///
    /// # Errors
    /// [`SdkError::Transport`] when the node does not answer or does not serve
    /// the list; the errors of the observation step.
    fn learn_own_list<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>>;
}

impl<N: DirectoryNode> OwnListLearner for DirectoryClient<N> {
    fn learn_own_list<'call>(
        &'call mut self,
        profile: &'call Profile,
        account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        Box::pin(async move {
            let keys = account.keys()?;
            let served = self
                .fetch_device_list(*profile.account_id().as_bytes())
                .await?;
            let _observed = served.observe_to_learn(profile, profile.account_id(), keys)?;
            Ok(())
        })
    }
}
