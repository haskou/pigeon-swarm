// SPDX-License-Identifier: AGPL-3.0-only
//! The paper-copy check of the seed on the handle (ADR 0001 section 2.5.2,
//! "Check my paper copy"): the call queues the read, and the owner thread
//! asks `pigeon_crypto` to compare the typed seed with the account of the open
//! profile. Nothing is changed or sent.

use std::future::Future;

use pigeon_crypto::{error::SeedError, seed::paper_check::PaperCheck};

use super::{Handle, HandleError, TypedSeed, local_read::LocalRead, wire::Slot};
use crate::error::SeedCause;

/// The answer of a paper-copy check. No variant carries a character of the
/// typed text or of the stored seed, and none says where a seed differs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaperSeedCheck {
    /// The typed seed derives the account of this profile: the copy is right.
    Match,
    /// The typed seed is well formed but derives another account: the copy is
    /// wrong somewhere, and the answer never says where.
    NoMatch,
    /// The check letters fail in these groups, numbered from 1 as the paper
    /// shows them: retype them. Found from the typed text alone; nothing was
    /// compared.
    RetypeGroups(Vec<usize>),
    /// The typed text is not a seed (a refused character, too few or too many
    /// characters, a count between the two forms). Nothing was compared.
    NotASeed(SeedCause),
}

impl PaperSeedCheck {
    /// The answer for what `check_paper_seed` returned: the one mapping of it.
    pub(super) fn of(checked: Result<PaperCheck, SeedError>) -> Self {
        match checked {
            Ok(PaperCheck::Match) => Self::Match,
            // Anything but a match is no match, an answer added later included.
            Ok(_) => Self::NoMatch,
            Err(SeedError::CheckMismatch { groups }) => {
                Self::RetypeGroups(groups.indexes().map(|index| index + 1).collect())
            }
            Err(other) => Self::NotASeed(SeedCause(other)),
        }
    }
}

impl Handle {
    /// Checks `typed`, the seed the user typed from the paper copy, against
    /// the account of the open profile (ADR 0001 section 2.5.2). It asks no
    /// node and writes nothing; the typed text is wiped on every answer.
    pub fn check_paper_seed(
        &self,
        typed: TypedSeed,
    ) -> impl Future<Output = Result<PaperSeedCheck, HandleError>> + Send + use<> {
        self.read(|reply| LocalRead::CheckPaperSeed {
            typed: Slot::new(typed),
            reply,
        })
    }
}
