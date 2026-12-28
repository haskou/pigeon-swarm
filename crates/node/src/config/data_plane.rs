// SPDX-License-Identifier: AGPL-3.0-only
//! The options of the data plane, `--data-plane-store-cap`, `--data-plane-block-kib` and
//! `--data-plane-serve-gib-per-day` (ADR 0009 section 2.10), validated at start-up by
//! [`Config::validate`].

use clap::{Arg, ArgGroup, ArgMatches, value_parser};
use pigeon_proto::object_manifest::BlockSize;

use super::{
    Config,
    builder::{ExtractError, option, optional, required},
    id,
};
use crate::objects::{ServeLimits, ServeLimitsError, ServeSettings, StoreCap};

/// The raw options; [`Config::data_plane`] validates them.
#[derive(Clone, Copy, Debug)]
pub struct DataPlaneArgs {
    /// The most stored bytes of all networks. Without it the node stores no objects.
    pub data_plane_store_cap: Option<u64>,
    /// The size of the blocks of a new object in KiB: 64, 128, 256, 512 or 1024.
    pub data_plane_block_kib: u32,
    /// The GiB of blocks that one network of the node serves in a day: 1 to 131 072.
    pub data_plane_serve_gib_per_day: u32,
}

/// The validated options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataPlaneLimits {
    /// The most stored bytes; `None` stores nothing.
    pub store_cap: Option<StoreCap>,
    /// The size of the blocks of a new object.
    pub block_size: BlockSize,
}

/// An option of the data plane is out of its bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DataPlaneError {
    /// The cap of the stored bytes.
    #[error(
        "--data-plane-store-cap must be {} to {} bytes",
        StoreCap::MIN_BYTES,
        StoreCap::MAX_BYTES
    )]
    StoreCap,
    /// The size of the blocks.
    #[error("--data-plane-block-kib must be 64, 128, 256, 512 or 1024")]
    BlockSize,
}

impl DataPlaneArgs {
    /// The group of these options in the definition of the program.
    pub(super) fn group() -> ArgGroup {
        ArgGroup::new("DataPlaneArgs").multiple(true).args([
            id::DATA_PLANE_STORE_CAP,
            id::DATA_PLANE_BLOCK_KIB,
            id::DATA_PLANE_SERVE_GIB_PER_DAY,
        ])
    }

    /// The arguments of these options, in the order of the help.
    pub(super) fn arguments() -> [Arg; 3] {
        [
            option(
                id::DATA_PLANE_STORE_CAP,
                "data-plane-store-cap",
                "BYTES",
                "PIGEON_DATA_PLANE_STORE_CAP",
                "The most bytes that the objects of all networks take on the disk, with the \
                 proofs of their blocks. No default: without it the node stores no objects. \
                 1048576 (1 MiB) to 1152921504606846976 (2^60)",
            )
            .value_parser(value_parser!(u64)),
            option(
                id::DATA_PLANE_BLOCK_KIB,
                "data-plane-block-kib",
                "KIB",
                "PIGEON_DATA_PLANE_BLOCK_KIB",
                "The size of the blocks of an object that this node makes, in KiB: 64, 128, 256, \
                 512 or 1024",
            )
            .value_parser(value_parser!(u32))
            .default_value("256"),
            option(
                id::DATA_PLANE_SERVE_GIB_PER_DAY,
                "data-plane-serve-gib-per-day",
                "GIB",
                "PIGEON_DATA_PLANE_SERVE_GIB_PER_DAY",
                "The most GiB of blocks that each network of this node serves to other nodes in \
                 24 hours, 1 to 131072. One node, one source prefix and all forwarded paths \
                 together get an eighth of it each, and an eighth is kept for the nodes of \
                 --peer or --private-peer",
            )
            .value_parser(value_parser!(u32))
            .default_value("64"),
        ]
    }

    /// Reads the options out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            data_plane_store_cap: optional::<u64>(matches, id::DATA_PLANE_STORE_CAP)?,
            data_plane_block_kib: required::<u32>(matches, id::DATA_PLANE_BLOCK_KIB)?,
            data_plane_serve_gib_per_day: required::<u32>(
                matches,
                id::DATA_PLANE_SERVE_GIB_PER_DAY,
            )?,
        })
    }
}

impl Config {
    /// The options of the data plane, validated.
    ///
    /// # Errors
    /// [`DataPlaneError`] naming the option; [`Config::validate`] refuses such a configuration
    /// before this is called.
    pub fn data_plane(&self) -> Result<DataPlaneLimits, DataPlaneError> {
        let store_cap = self
            .data_plane
            .data_plane_store_cap
            .map(|bytes| StoreCap::new(bytes).ok_or(DataPlaneError::StoreCap))
            .transpose()?;
        let wanted = u64::from(self.data_plane.data_plane_block_kib) * 1_024;
        let block_size = (BlockSize::MIN.log2()..=BlockSize::MAX.log2())
            .filter_map(|log2| BlockSize::from_log2(log2).ok())
            .find(|size| size.bytes() == wanted)
            .ok_or(DataPlaneError::BlockSize)?;
        Ok(DataPlaneLimits {
            store_cap,
            block_size,
        })
    }

    /// What the node serves of its objects.
    ///
    /// # Errors
    /// [`ServeLimitsError`] naming the option; [`Config::validate`] refuses such a
    /// configuration before this is called.
    pub fn serve_limits(&self) -> Result<ServeLimits, ServeLimitsError> {
        ServeLimits::new(ServeSettings {
            gib_per_day: self.data_plane.data_plane_serve_gib_per_day,
            ..ServeSettings::default()
        })
    }
}

#[cfg(test)]
mod tests;
