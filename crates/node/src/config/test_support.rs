// SPDX-License-Identifier: AGPL-3.0-only
//! The command-line parser the configuration tests share.

use clap::Parser as _;

use super::Config;

/// The configuration of `pigeon-node` run with the arguments `extra`; the
/// parse must succeed (the refusals under test are the validation's).
pub(crate) fn parse(extra: &[&str]) -> Config {
    let mut arguments = vec!["pigeon-node"];
    arguments.extend_from_slice(extra);
    Config::try_parse_from(arguments).unwrap()
}
