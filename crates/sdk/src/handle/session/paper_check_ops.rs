// SPDX-License-Identifier: AGPL-3.0-only
//! The paper-copy check of the seed (ADR 0001 section 2.5.2): the typed text
//! goes by value to `pigeon_crypto`, with the account this profile was bound
//! to at open. The seed of the profile is not unsealed and no node is asked,
//! so the command cannot be cut short.

use pigeon_crypto::seed::paper_check::check_paper_seed;

use super::Session;
use crate::{
    handle::{PaperSeedCheck, TypedSeed, command::Reply, wire::Slot},
    port::{DirectoryConnector, LinkingConnector, NodeConnector},
};

impl<C> Session<'_, '_, C>
where
    C: NodeConnector + DirectoryConnector + LinkingConnector + 'static,
{
    pub(super) fn check_paper_seed(&self, typed: Slot<TypedSeed>, reply: Reply<PaperSeedCheck>) {
        let account = self.profile.account_id();
        let checked = check_paper_seed(typed.into_inner().into_text(), account);
        reply.send(Ok(PaperSeedCheck::of(checked)));
    }
}
