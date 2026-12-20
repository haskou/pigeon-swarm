// SPDX-License-Identifier: AGPL-3.0-only
//! The one switch of the dial filter, `--allow-internal-addresses` (ADR 0015
//! "What the gateway dials"; networks design section 4.3.1): off
//! unless set, the node dials and caches public addresses only. Set, it also
//! admits RFC 1918, ULA and CGNAT, for a network that is private by
//! construction, and never the address class of section 4.3.3.1.

use clap::{Arg, ArgAction, ArgMatches};
use pigeon_net::dial_filter::DialPolicy;

use super::{
    Config,
    builder::{ExtractError, option, switch},
    id,
};

/// The raw flag; [`Config::dial_policy`] reads it.
#[derive(Clone, Debug)]
pub struct DialArgs {
    /// Admit RFC 1918, ULA and CGNAT addresses when the node dials or caches
    /// an address it learned from the network. Off unless set. It never admits
    /// loopback, link-local, multicast, the unspecified address, port 0 or an
    /// IPv4-mapped address, and it never changes `--peer`, which the operator
    /// lists.
    pub allow_internal_addresses: bool,
}

impl DialArgs {
    /// The arguments of this flag.
    pub(super) fn arguments() -> [Arg; 1] {
        [option(
            id::ALLOW_INTERNAL_ADDRESSES,
            "allow-internal-addresses",
            "ALLOW_INTERNAL_ADDRESSES",
            "PIGEON_ALLOW_INTERNAL_ADDRESSES",
            "Dial and cache RFC 1918, unique local (ULA) and CGNAT addresses that this node learns \
             from the network, for a network that is private by construction. Off unless set. \
             Loopback, link-local, multicast, the unspecified address, port 0 and IPv4-mapped \
             addresses stay refused, and `--peer` is not filtered",
        )
        .action(ArgAction::SetTrue)]
    }

    /// Reads the flag out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            allow_internal_addresses: switch(matches, id::ALLOW_INTERNAL_ADDRESSES)?,
        })
    }
}

impl Config {
    /// The dial filter policy: public addresses only, or public plus the
    /// internal ranges when `--allow-internal-addresses` is set.
    #[must_use]
    pub const fn dial_policy(&self) -> DialPolicy {
        if self.dial.allow_internal_addresses {
            DialPolicy::PublicPlusInternal
        } else {
            DialPolicy::Public
        }
    }
}
