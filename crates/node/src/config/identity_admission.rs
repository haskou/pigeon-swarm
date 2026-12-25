// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the admission of new identities (ADR 0014 section
//! 2.4.1): `--allow-new-identities` and `--max-identities`, validated together
//! at start-up like the other limits.
//!
//! They are about the public network: a private network takes no first document
//! from a client (ADR 0038 section 2.2). The node refuses to start with a number
//! that cannot work, with the switch and no quota, or with a quota and no
//! switch. There is no default quota (no number is decided: the owner chooses,
//! as for `--max-mailboxes`).

use std::num::NonZeroU64;

use clap::{Arg, ArgAction, ArgMatches, value_parser};

use super::{
    builder::{ExtractError, option, optional, switch},
    id,
};
use crate::records::identity_doc::IdentityAdmission;

/// Why the flags of the admission of new identities do not make a policy. The
/// text names the flag, never a value that was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdentityAdmissionError {
    /// `--max-identities` is zero.
    #[error("--max-identities must be greater than zero")]
    ZeroQuota,
    /// The switch is on and there is no quota (ADR 0014 section 2.4.1).
    #[error("--allow-new-identities needs --max-identities (no default quota)")]
    MissingQuota,
    /// A quota without the switch would be ignored in silence.
    #[error("--max-identities has no effect without --allow-new-identities")]
    QuotaWithoutSwitch,
}

/// The raw flags; [`IdentityAdmissionArgs::policy`] validates them.
#[derive(Clone, Debug, Default)]
pub struct IdentityAdmissionArgs {
    /// Allow identities to enter the public network through this node: it then
    /// takes the first `IdentityDoc` of an unknown account that a client submits,
    /// when it lists that network (ADR 0014 section 2.4.1). Off unless set. Needs
    /// `--max-identities`.
    /// It gates only identities that enter through this node, not records that
    /// arrive by replication or by a bridge.
    pub allow_new_identities: bool,

    /// Most identities that entered through this node. Over it a first
    /// `IdentityDoc` gets an explicit quota error and nothing is removed. No
    /// default: no number is decided, so the owner must choose one;
    /// required with `--allow-new-identities` and meaningless without it.
    pub max_identities: Option<u64>,
}

impl IdentityAdmissionArgs {
    /// The arguments of these flags, in the order of the help.
    pub(super) fn arguments() -> [Arg; 2] {
        [
            option(
                id::ALLOW_NEW_IDENTITIES,
                "allow-new-identities",
                "ALLOW_NEW_IDENTITIES",
                "PIGEON_ALLOW_NEW_IDENTITIES",
                "Allow identities to enter the public network through this node: it then takes the \
             first `IdentityDoc` of an unknown account that a client submits, when it lists that \
             network (ADR 0014 section 2.4.1). Off unless set. Needs `--max-identities`. It gates \
             only identities that enter through this node, not records that arrive by \
             replication or by a bridge",
            )
            .action(ArgAction::SetTrue),
            option(
                id::MAX_IDENTITIES,
                "max-identities",
                "MAX_IDENTITIES",
                "PIGEON_MAX_IDENTITIES",
                "Most identities that entered through this node. Over it a first `IdentityDoc` \
             gets an explicit quota error and nothing is removed. No default: no number is \
             decided, so the owner must choose one; required with `--allow-new-identities` \
             and meaningless without it",
            )
            .value_parser(value_parser!(u64)),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            allow_new_identities: switch(matches, id::ALLOW_NEW_IDENTITIES)?,
            max_identities: optional::<u64>(matches, id::MAX_IDENTITIES)?,
        })
    }

    /// The policy these flags ask for.
    ///
    /// # Errors
    /// [`IdentityAdmissionError`] naming the flag that cannot work.
    pub fn policy(&self) -> Result<IdentityAdmission, IdentityAdmissionError> {
        if self.max_identities == Some(0) {
            return Err(IdentityAdmissionError::ZeroQuota);
        }
        match (self.allow_new_identities, self.max_identities) {
            (false, None) => Ok(IdentityAdmission::Closed),
            (false, Some(_)) => Err(IdentityAdmissionError::QuotaWithoutSwitch),
            (true, max_identities) => max_identities
                .and_then(NonZeroU64::new)
                .map(|max_identities| IdentityAdmission::Open { max_identities })
                .ok_or(IdentityAdmissionError::MissingQuota),
        }
    }

    /// Checks the flags as the start-up validation of [`Config`](super::Config)
    /// does.
    ///
    /// # Errors
    /// The text of the [`IdentityAdmissionError`], which names the flag.
    pub fn validate(&self) -> Result<(), String> {
        self.policy().map(drop).map_err(|error| error.to_string())
    }

    /// The policy, or [`IdentityAdmission::Closed`] when the flags do not make
    /// one: an unvalidated configuration never opens the node.
    #[must_use]
    pub fn policy_or_closed(&self) -> IdentityAdmission {
        self.policy().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests;
