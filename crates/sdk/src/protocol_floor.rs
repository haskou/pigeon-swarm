// SPDX-License-Identifier: AGPL-3.0-only
//! The version floor of the wire protocols that a client dials (ADR 0012 section 10.2, row V10;
//! rule AG3): the lowest version of each protocol that the client accepts from a node, per
//! network.
//!
//! A protocol version is the last segment of its libp2p id (`/pigeon/mailbox/1` is version 1,
//! `/pigeon/directory/0` is version 0). A node that answers "unsupported" to every version at or
//! above the floor is refused, so a malicious node cannot push a client back to an old version by
//! refusing the new one. The floor is a client setting: a node dials none of these protocols and
//! serves the one id per protocol that its release has.
//!
//! [`WireProtocol`] is the table of the protocols and the ids a release serves; its versions are
//! the constants next to the ids in `pigeon-proto`. The valid floors of a protocol are exactly the
//! versions in that table, and the default is the newest. [`ProtocolFloors`] is the validated
//! setting: it is built once, at construction, from the networks of the client and the entries of
//! its configuration, and a value that is not valid is refused there, never at the dial.

use std::{collections::HashSet, ops::RangeInclusive};

use pigeon_proto::{
    directory, mailbox_v1,
    mailbox_v1::notify::{
        INTRO_NOTIFY_PROTOCOL_NAME, MAILBOX_NOTIFY_PROTOCOL_NAME, NOTIFY_PROTOCOL_VERSION,
    },
};

use crate::identifiers::NetworkId;

/// A wire protocol that a client dials and that has a floor of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WireProtocol {
    /// `/pigeon/mailbox/1` (ADR 0021 section 2.12).
    Mailbox,
    /// `/pigeon/directory/0` (ADR 0014 section 2.1).
    Directory,
    /// `/pigeon/mailbox-notify/1` (ADR 0036 rule 1), the notify stream of a class U connection.
    MailboxNotify,
    /// `/pigeon/intro-notify/1` (ADR 0036 rule 1), the notify stream of a class N connection.
    IntroNotify,
}

impl WireProtocol {
    /// Every protocol of the table.
    pub const ALL: [Self; 4] = [
        Self::Mailbox,
        Self::Directory,
        Self::MailboxNotify,
        Self::IntroNotify,
    ];

    /// The key that names the protocol in the configuration of the client.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Mailbox => "mailbox",
            Self::Directory => "directory",
            Self::MailboxNotify => "mailbox-notify",
            Self::IntroNotify => "intro-notify",
        }
    }

    /// The protocol of a configuration key, `None` for a key that is not in the table.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|protocol| protocol.key() == key)
    }

    /// The libp2p id of the one version that this release serves.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Mailbox => mailbox_v1::PROTOCOL_NAME,
            Self::Directory => directory::PROTOCOL_NAME,
            Self::MailboxNotify => MAILBOX_NOTIFY_PROTOCOL_NAME,
            Self::IntroNotify => INTRO_NOTIFY_PROTOCOL_NAME,
        }
    }

    /// The newest version that this release serves, and the default floor.
    #[must_use]
    pub const fn newest(self) -> u32 {
        match self {
            Self::Mailbox => mailbox_v1::PROTOCOL_VERSION,
            Self::Directory => directory::PROTOCOL_VERSION,
            Self::MailboxNotify | Self::IntroNotify => NOTIFY_PROTOCOL_VERSION,
        }
    }

    /// The oldest version that this release serves. A release serves one id per protocol (ADR 0012
    /// sections 2.12 and 10.1: no dual accept before the first public release), so it is the
    /// newest.
    #[must_use]
    pub const fn oldest(self) -> u32 {
        self.newest()
    }

    /// The floors that are valid for this protocol.
    #[must_use]
    pub const fn valid_floors(self) -> RangeInclusive<u32> {
        self.oldest()..=self.newest()
    }
}

/// Why a floor setting was refused when the setting was built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProtocolFloorError {
    /// The entry names a network that the client does not have.
    #[error("a protocol floor names a network that this client does not have")]
    UnknownNetwork,
    /// The entry names a protocol that is not in the table.
    #[error("`{key}` is not a protocol with a floor")]
    UnknownProtocol {
        /// The key that was given.
        key: String,
    },
    /// The value is below the oldest or above the newest id that the release serves.
    #[error(
        "the floor {version} of the {protocol} protocol is outside {oldest} to {newest}, the \
         versions this release serves"
    )]
    OutOfRange {
        /// The key of the protocol.
        protocol: &'static str,
        /// The value that was given.
        version: u32,
        /// The oldest version the release serves.
        oldest: u32,
        /// The newest version the release serves.
        newest: u32,
    },
    /// Two entries name the same network and protocol.
    #[error("the {protocol} protocol has two floors for one network")]
    Duplicate {
        /// The key of the protocol.
        protocol: &'static str,
    },
}

/// One entry of the configuration: the floor of one protocol on one network, with the protocol as
/// the key that the file holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorSetting {
    network: NetworkId,
    protocol: String,
    version: u32,
}

impl FloorSetting {
    /// The entry that sets `protocol` on `network` to `version`.
    #[must_use]
    pub fn new(network: NetworkId, protocol: impl Into<String>, version: u32) -> Self {
        Self {
            network,
            protocol: protocol.into(),
            version,
        }
    }
}

/// The validated floors of a client: a value for every protocol on every network that the client
/// has, the newest where the configuration is silent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolFloors {
    networks: Vec<NetworkId>,
    set: Vec<(NetworkId, WireProtocol, u32)>,
}

impl ProtocolFloors {
    /// The floors of a client with `networks`, from the `settings` of its configuration.
    ///
    /// # Errors
    /// [`ProtocolFloorError`] for an entry whose network is not in `networks`, whose protocol is
    /// not in the table, whose value is not one that the release serves, or that repeats an
    /// earlier one.
    pub fn new(
        networks: &[NetworkId],
        settings: impl IntoIterator<Item = FloorSetting>,
    ) -> Result<Self, ProtocolFloorError> {
        let mut seen = HashSet::new();
        let mut set = Vec::new();
        for setting in settings {
            if !networks.contains(&setting.network) {
                return Err(ProtocolFloorError::UnknownNetwork);
            }
            let protocol = WireProtocol::from_key(&setting.protocol).ok_or_else(|| {
                ProtocolFloorError::UnknownProtocol {
                    key: setting.protocol.clone(),
                }
            })?;
            if !protocol.valid_floors().contains(&setting.version) {
                return Err(ProtocolFloorError::OutOfRange {
                    protocol: protocol.key(),
                    version: setting.version,
                    oldest: protocol.oldest(),
                    newest: protocol.newest(),
                });
            }
            if !seen.insert((setting.network.clone(), protocol)) {
                return Err(ProtocolFloorError::Duplicate {
                    protocol: protocol.key(),
                });
            }
            set.push((setting.network, protocol, setting.version));
        }
        Ok(Self {
            networks: networks.to_vec(),
            set,
        })
    }

    /// The floor of `protocol` on `network`; `None` when the client has no such network.
    #[must_use]
    pub fn floor(&self, network: &NetworkId, protocol: WireProtocol) -> Option<u32> {
        if !self.networks.contains(network) {
            return None;
        }
        Some(set_floor(&self.set, network, protocol).unwrap_or_else(|| protocol.newest()))
    }
}

/// The floor that the configuration sets for `protocol` on `network`, if it sets one.
fn set_floor(
    set: &[(NetworkId, WireProtocol, u32)],
    network: &NetworkId,
    protocol: WireProtocol,
) -> Option<u32> {
    set.iter()
        .find(|(held, kind, _)| held == network && *kind == protocol)
        .map(|(_, _, version)| *version)
}

#[cfg(test)]
mod tests;
