// SPDX-License-Identifier: AGPL-3.0-only
//! The two settings of the node proof of work, `--accepted-pow-difficulty` and
//! `--proof-deadline-secs` (ADR 0034 sections 2.4, 2.7 and 5), validated at
//! start-up by [`Config::validate`].
//!
//! The accepted difficulty runs from the protocol floor to the ceiling of
//! `pigeon_crypto::node_pow`, so no value below the floor reaches the node. The
//! floor, the ceiling and `OWN_DIFFICULTY` are constants of the release and
//! have no flag here. The deadline runs from the establishment of a connection
//! until its proof exchange has verified.

use std::{ops::RangeInclusive, sync::LazyLock, time::Duration};

use clap::{Arg, ArgMatches, value_parser};
use pigeon_crypto::node_pow::PowDifficulty;

use crate::flag_range::{OutOfRange, in_range};

use super::{
    Config,
    builder::{ExtractError, option, required},
    id,
};

/// The flag of the accepted difficulty.
const ACCEPTED_FLAG: &str = "--accepted-pow-difficulty";
/// The flag of the proof deadline.
const DEADLINE_FLAG: &str = "--proof-deadline-secs";

/// Valid `--proof-deadline-secs` (ADR 0034 section 2.4).
const DEADLINE_BOUNDS: RangeInclusive<u32> = 1..=30;
/// The default `--proof-deadline-secs`: the handshake timeout of QUIC (ADR 0034
/// section 2.4).
const DEFAULT_DEADLINE_SECS: u32 = 5;

/// The defaults of the flags as `clap` takes them: text that lives for the whole
/// program. One source of truth: the constants above and the floor.
static DEFAULT_ACCEPTED_TEXT: LazyLock<String> =
    LazyLock::new(|| PowDifficulty::FLOOR.bits().to_string());
static DEFAULT_DEADLINE_TEXT: LazyLock<String> =
    LazyLock::new(|| DEFAULT_DEADLINE_SECS.to_string());

/// Why the node proof settings are refused at start-up. The text names the flag
/// and both ends of its range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{flag} must be {min} to {max}")]
pub struct NodeProofError {
    /// The flag that is out of range.
    pub flag: &'static str,
    /// The least valid value.
    pub min: u32,
    /// The greatest valid value.
    pub max: u32,
}

impl NodeProofError {
    /// The refusal of an accepted difficulty outside the floor and the ceiling.
    fn accepted_difficulty() -> Self {
        Self {
            flag: ACCEPTED_FLAG,
            min: u32::from(PowDifficulty::FLOOR.bits()),
            max: u32::from(PowDifficulty::CEILING.bits()),
        }
    }
}

impl From<OutOfRange> for NodeProofError {
    fn from(refused: OutOfRange) -> Self {
        Self {
            flag: refused.flag,
            min: refused.min,
            max: refused.max,
        }
    }
}

/// The validated settings of the proof exchange: what the node requires of every
/// peer, and how long a connection has to prove itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeProofPolicy {
    /// The difficulty the node requires of every peer: the floor or more.
    pub accepted: PowDifficulty,
    /// From the establishment of a connection until its proof has verified.
    pub deadline: Duration,
}

/// The raw flags; [`Config::node_proof_policy`] validates them.
#[derive(Clone, Debug)]
pub struct NodeProofArgs {
    /// Bits of difficulty the node requires of every peer (ADR 0034 section
    /// 2.7). The protocol floor 28 to the ceiling 40. A node grinds its own
    /// proof at the larger of this value and the difficulty of its release.
    pub accepted_pow_difficulty: u32,

    /// Seconds a new connection has to prove itself (ADR 0034 section 2.4).
    /// 1 to 30.
    pub proof_deadline_secs: u32,
}

impl NodeProofArgs {
    /// The arguments of these flags, in the order of the help.
    pub(super) fn arguments() -> [Arg; 2] {
        [
            option(
                id::ACCEPTED_POW_DIFFICULTY,
                "accepted-pow-difficulty",
                "ACCEPTED_POW_DIFFICULTY",
                "PIGEON_ACCEPTED_POW_DIFFICULTY",
                "Bits of proof of work the node requires in the PeerId of every node peer \
                 (ADR 0034 section 2.7); validated at start, and checked on every connection \
                 that proves itself as a node (a client carries no proof). The protocol floor, 28, to the ceiling, 40; a higher value will only isolate this node from \
                 peers that hold less",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_ACCEPTED_TEXT.as_str()),
            option(
                id::PROOF_DEADLINE_SECS,
                "proof-deadline-secs",
                "PROOF_DEADLINE_SECS",
                "PIGEON_PROOF_DEADLINE_SECS",
                "Seconds a new connection has to prove itself before the node closes it \
                 (ADR 0034 section 2.4); validated at start, and enforced on every new \
                 connection. 1 to 30",
            )
            .value_parser(value_parser!(u32))
            .default_value(DEFAULT_DEADLINE_TEXT.as_str()),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            accepted_pow_difficulty: required::<u32>(matches, id::ACCEPTED_POW_DIFFICULTY)?,
            proof_deadline_secs: required::<u32>(matches, id::PROOF_DEADLINE_SECS)?,
        })
    }
}

impl Config {
    /// The settings of the proof exchange, validated.
    ///
    /// # Errors
    /// [`NodeProofError`] naming the flag that is out of range;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn node_proof_policy(&self) -> Result<NodeProofPolicy, NodeProofError> {
        let accepted = u8::try_from(self.node_proof.accepted_pow_difficulty)
            .ok()
            .and_then(|bits| PowDifficulty::new(bits).ok())
            .ok_or_else(NodeProofError::accepted_difficulty)?;
        let deadline = in_range(
            DEADLINE_FLAG,
            self.node_proof.proof_deadline_secs,
            &DEADLINE_BOUNDS,
        )?;
        Ok(NodeProofPolicy {
            accepted,
            deadline: Duration::from_secs(u64::from(deadline)),
        })
    }
}
