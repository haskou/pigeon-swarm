// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the publish rate of device linking (ADR 0025 section 2.6.6,
//! card PS-616): `--linking-publish-per-hour` and `--linking-publish-burst`.
//!
//! Both are validated at start-up by [`Config::validate`]: a value out of range,
//! or a burst above the hourly rate, stops the node before it opens anything.
//! An unknown `--linking-*` flag is refused by the parser.

use clap::{Arg, ArgMatches, value_parser};

use super::{
    Config,
    builder::{ExtractError, option, required},
    id,
};
use crate::linking::{PublishRate, PublishRateError};

/// The raw flags; [`Config::linking_publish_rate`] validates them.
#[derive(Clone, Debug)]
pub struct LinkingArgs {
    /// `PublishLinkingBundle` tokens one source prefix gets per hour (ADR 0025
    /// section 2.6.6). 1 to 60.
    pub linking_publish_per_hour: u32,

    /// `PublishLinkingBundle` tokens one source prefix may spend at once after
    /// being idle. 1 to 20, at most `--linking-publish-per-hour`.
    pub linking_publish_burst: u32,
}

impl LinkingArgs {
    /// The arguments of these flags, in the order of the help.
    pub(super) fn arguments() -> [Arg; 2] {
        [
            option(
                id::LINKING_PUBLISH_PER_HOUR,
                "linking-publish-per-hour",
                "LINKING_PUBLISH_PER_HOUR",
                "PIGEON_LINKING_PUBLISH_PER_HOUR",
                "`PublishLinkingBundle` tokens one source prefix gets per hour (ADR 0025 section \
             2.6.6). 1 to 60",
            )
            .value_parser(value_parser!(u32))
            .default_value("10"),
            option(
                id::LINKING_PUBLISH_BURST,
                "linking-publish-burst",
                "LINKING_PUBLISH_BURST",
                "PIGEON_LINKING_PUBLISH_BURST",
                "`PublishLinkingBundle` tokens one source prefix may spend at once after being \
             idle. 1 to 20, at most `--linking-publish-per-hour`",
            )
            .value_parser(value_parser!(u32))
            .default_value("5"),
        ]
    }

    /// Reads the flags out of the matches of [`Self::arguments`].
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            linking_publish_per_hour: required::<u32>(matches, id::LINKING_PUBLISH_PER_HOUR)?,
            linking_publish_burst: required::<u32>(matches, id::LINKING_PUBLISH_BURST)?,
        })
    }
}

impl Config {
    /// The publish rate of one source prefix, validated.
    ///
    /// # Errors
    /// [`PublishRateError`] naming the flag that is refused;
    /// [`Config::validate`] refuses such a configuration before this is called.
    pub fn linking_publish_rate(&self) -> Result<PublishRate, PublishRateError> {
        PublishRate::new(
            self.intro.linking.linking_publish_per_hour,
            self.intro.linking.linking_publish_burst,
        )
    }
}
