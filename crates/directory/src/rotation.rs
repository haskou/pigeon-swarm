// SPDX-License-Identifier: AGPL-3.0-only
//! The rotation of the R3 fetch of the linking reply: every directory node of
//! the rotation is asked once, in order, and every answer reaches the
//! decision (ADR 0025 section 9.7).
//!
//! The loop never filters, dedupes or reorders: the bytes of each answer go
//! into [`FetchedAnswers::from_node`] as they arrived, so a fork that one node
//! served cannot be dropped before pigeon-crypto decides. A node that does not
//! answer gives no answer; a source that serves another account's bytes is
//! still kept, because the decision refuses it, not the loop.

use std::future::Future;

use pigeon_crypto::{
    account::AccountId,
    clock::MaybeSend,
    error::RecordError,
    identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList},
};
use pigeon_directory_charter::DirectoryCharter;

/// Where the rotation asks: the nodes of the rotation, one request each.
pub trait RotationSource {
    /// Why a request failed (the transport's own error, never a list byte).
    type Error;

    /// How many nodes the rotation has.
    fn node_count(&self) -> usize;

    /// The `DeviceList` bytes that the node at `node` (a position below
    /// [`Self::node_count`]) serves for `account_id`, not verified.
    fn fetch_device_list(
        &mut self,
        node: usize,
        account_id: &AccountId,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + MaybeSend;
}

/// Asks every node of `source` once, in order, for the `DeviceList` of
/// `account_id`, and returns every answer as one set. A node whose request
/// fails gives no answer. `stop` is asked before each node: when it says yes
/// the rotation ends there and the set records that not every node was asked,
/// so the decision never confirms on it.
///
/// # Errors
///
/// The error of [`FetchedAnswers::from_node`], which refuses a list fetched for
/// another account; every list made here is for `account_id`, so none arises.
pub async fn fetch_every_answer<S: RotationSource>(
    source: &mut S,
    account_id: &AccountId,
    mut stop: impl FnMut() -> bool,
) -> Result<FetchedAnswers, RecordError> {
    let charter = DirectoryCharter::mint();
    let mut answers = Vec::new();
    let mut asked = AskedNodes::Every;
    for node in 0..source.node_count() {
        if stop() {
            asked = AskedNodes::StoppedEarly;
            break;
        }
        if let Ok(bytes) = source.fetch_device_list(node, account_id).await {
            answers.push(FetchedDeviceList::from_node(account_id, bytes, &charter));
        }
    }
    FetchedAnswers::from_node(account_id, answers, asked, &charter)
}
