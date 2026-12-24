// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the admission of new identities (ADR 0014 section
//! 2.4.1): `--allow-new-identities`, `--max-identities` and
//! `--served-network`, validated together at start-up like the other limits.
//!
//! The node refuses to start with a number that cannot work, with the switch
//! and no quota or no network, with a quota and no switch, or with a network id
//! that is not 1 to 255 bytes of hexadecimal. Served networks without the switch
//! are for the accounts that already hold a place on this node; no network
//! means none of them, never every network (ADR 0030 section 2.3). There is no
//! default quota (no number is decided: the owner chooses, as for
//! `--max-mailboxes`), and no default network.

use std::num::NonZeroU64;

use clap::{Arg, ArgAction, ArgMatches, value_parser};
use pigeon_proto::identity_records::{MAX_NETWORK_ID_BYTES, NetworkId};

use super::{
    builder::{ExtractError, option, optional, repeated, switch},
    id,
};
use crate::records::identity_doc::{IdentityAdmission, NoServedNetwork, ServedNetworks};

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
    /// The switch is on and the node serves no network to admit them to.
    #[error("--allow-new-identities needs at least one --served-network")]
    MissingServedNetwork,
    /// A quota without the switch would be ignored in silence.
    #[error("--max-identities has no effect without --allow-new-identities")]
    QuotaWithoutSwitch,
    /// `--served-network` is not 1 to 255 bytes written as hexadecimal.
    #[error("--served-network must be 1 to {MAX_NETWORK_ID_BYTES} bytes written as hexadecimal")]
    BadNetworkId,
}

/// The raw flags; [`IdentityAdmissionArgs::policy`] validates them.
#[derive(Clone, Debug, Default)]
pub struct IdentityAdmissionArgs {
    /// Allow identities to enter a network through this node: it then takes the
    /// first `IdentityDoc` of an unknown account that a client submits (ADR 0014 section 2.4.1).
    /// Off unless set. Needs `--max-identities` and `--served-network`.
    /// It gates only identities that enter through this node, not records that
    /// arrive by replication or by a bridge.
    pub allow_new_identities: bool,

    /// Most identities that entered through this node. Over it a first
    /// `IdentityDoc` gets an explicit quota error and nothing is removed. No
    /// default: no number is decided, so the owner must choose one;
    /// required with `--allow-new-identities` and meaningless without it.
    pub max_identities: Option<u64>,

    /// A network this node serves, as the hexadecimal of its id (1 to 255
    /// bytes; repeatable, or comma-separated in the env var). A first
    /// `IdentityDoc` is taken only if it lists one of them, and a username only
    /// in one of them. Needed with `--allow-new-identities`; without it, the
    /// accounts that already entered through this node can still publish a new
    /// username in these networks.
    pub served_networks: Vec<String>,
}

impl IdentityAdmissionArgs {
    /// The arguments of these flags, in the order of the help.
    pub(super) fn arguments() -> [Arg; 3] {
        [
            option(
                id::ALLOW_NEW_IDENTITIES,
                "allow-new-identities",
                "ALLOW_NEW_IDENTITIES",
                "PIGEON_ALLOW_NEW_IDENTITIES",
                "Allow identities to enter a network through this node: it then takes the first \
             `IdentityDoc` of an unknown account that a client submits (ADR 0014 section 2.4.1). \
             Off unless \
             set. Needs `--max-identities` and `--served-network`. It gates only identities \
             that enter through this node, not records that arrive by replication or by a \
             bridge",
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
            option(
                id::SERVED_NETWORKS,
                "served-network",
                "SERVED_NETWORKS",
                "PIGEON_SERVED_NETWORKS",
                "A network this node serves, as the hexadecimal of its id (1 to 255 bytes; \
             repeatable, or comma-separated in the env var). A first `IdentityDoc` is taken \
             only if it lists one of them, and a username only in one of them. Needed with \
             `--allow-new-identities`; without it, the accounts that already entered through \
             this node can still publish a new username in these networks",
            )
            .action(ArgAction::Append)
            .value_delimiter(',')
            .value_parser(value_parser!(String)),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            allow_new_identities: switch(matches, id::ALLOW_NEW_IDENTITIES)?,
            max_identities: optional::<u64>(matches, id::MAX_IDENTITIES)?,
            served_networks: repeated::<String>(matches, id::SERVED_NETWORKS)?,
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
        let served = self
            .served_networks
            .iter()
            .map(|text| network_id(text))
            .collect::<Result<Vec<_>, _>>()?;
        if !self.allow_new_identities {
            return match (self.max_identities, ServedNetworks::new(served)) {
                (Some(_), _) => Err(IdentityAdmissionError::QuotaWithoutSwitch),
                (None, Ok(served_networks)) => {
                    Ok(IdentityAdmission::ClosedServing { served_networks })
                }
                (None, Err(NoServedNetwork)) => Ok(IdentityAdmission::Closed),
            };
        }
        let max_identities = self
            .max_identities
            .and_then(NonZeroU64::new)
            .ok_or(IdentityAdmissionError::MissingQuota)?;
        let served_networks = ServedNetworks::new(served)
            .map_err(|_| IdentityAdmissionError::MissingServedNetwork)?;
        Ok(IdentityAdmission::Open {
            max_identities,
            served_networks,
        })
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

/// A network id from the hexadecimal of its bytes.
fn network_id(text: &str) -> Result<NetworkId, IdentityAdmissionError> {
    let digits = text.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return Err(IdentityAdmissionError::BadNetworkId);
    }
    let (pairs, _) = digits.as_chunks::<2>();
    let bytes = pairs
        .iter()
        .map(|[high, low]| Some((nibble(*high)? << 4) | nibble(*low)?))
        .collect::<Option<Vec<u8>>>()
        .ok_or(IdentityAdmissionError::BadNetworkId)?;
    NetworkId::new(bytes).map_err(|_| IdentityAdmissionError::BadNetworkId)
}

fn nibble(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

#[cfg(test)]
mod tests;
