// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the publish rate of device linking (ADR 0025 section 2.6.6,
//! card PS-616): `--linking-publish-per-hour` and `--linking-publish-burst`.
//!
//! Both are validated at start-up by [`Config::validate`]: a value out of range,
//! or a burst above the hourly rate, stops the node before it opens anything.
//! An unknown `--linking-*` flag is refused by the parser.

use clap::Args;

use super::Config;
use crate::linking::{PublishRate, PublishRateError};

/// The raw flags; [`Config::linking_publish_rate`] validates them.
#[derive(Args, Clone, Debug)]
pub struct LinkingArgs {
    /// `PublishLinkingBundle` tokens one source prefix gets per hour (ADR 0025
    /// section 2.6.6). 1 to 60.
    #[arg(long, env = "PIGEON_LINKING_PUBLISH_PER_HOUR", default_value_t = 10)]
    pub linking_publish_per_hour: u32,

    /// `PublishLinkingBundle` tokens one source prefix may spend at once after
    /// being idle. 1 to 20, at most `--linking-publish-per-hour`.
    #[arg(long, env = "PIGEON_LINKING_PUBLISH_BURST", default_value_t = 5)]
    pub linking_publish_burst: u32,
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
