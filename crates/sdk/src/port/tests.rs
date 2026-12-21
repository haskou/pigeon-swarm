// SPDX-License-Identifier: AGPL-3.0-only
//! The provided answers of [`OwnMailboxNode`]: a connection that implements only the required
//! requests cannot name its node, so it is never sent a token.

use std::future::Future;

use pigeon_crypto::{mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration};
use pigeon_proto::mailbox_v1::MailboxBlobDigests;

use super::OwnMailboxNode;
use crate::{error::TransportError, mailbox_vault::SendPermit};

/// A connection with the required requests only.
struct Bare;

impl OwnMailboxNode for Bare {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Ok(Vec::new()))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Ok(()))
    }
}

#[test]
fn a_connection_that_does_not_name_its_node_has_no_peer_id() {
    assert_eq!(Bare.node_peer_id(), None);
}
