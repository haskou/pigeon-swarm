// SPDX-License-Identifier: AGPL-3.0-only
//! The arguments of what the node hands out: one-time prekeys. The admission
//! of new mailboxes is `MailboxAdmissionArgs`.

use clap::{Arg, value_parser};

use super::super::{builder::option, id};

/// The one-time prekey limits (ADR 0014 section 2.7).
pub(super) fn prekey_arguments() -> [Arg; 4] {
    [
        option(
            id::PREKEY_REQUESTER_PER_HOUR,
            "prekey-requester-per-hour",
            "PREKEY_REQUESTER_PER_HOUR",
            "PIGEON_PREKEY_REQUESTER_PER_HOUR",
            "One-time prekeys one requester (source prefix) may take per hour from one device \
             (ADR 0014 section 2.7). 1 to 60",
        )
        .value_parser(value_parser!(u32))
        .default_value("10"),
        option(
            id::PREKEY_REQUESTER_BURST,
            "prekey-requester-burst",
            "PREKEY_REQUESTER_BURST",
            "PIGEON_PREKEY_REQUESTER_BURST",
            "One-time prekeys one requester may take from one device at once after being \
             idle. 1 to 20, at most `--prekey-requester-per-hour`",
        )
        .value_parser(value_parser!(u32))
        .default_value("5"),
        option(
            id::PREKEY_TARGET_PER_HOUR,
            "prekey-target-per-hour",
            "PREKEY_TARGET_PER_HOUR",
            "PIGEON_PREKEY_TARGET_PER_HOUR",
            "One-time prekeys handed out per hour for one device, over all requesters. 1 to \
             1000, at least \
             `--prekey-requester-per-hour`. At a limit the bundle is served without a \
             one-time prekey",
        )
        .value_parser(value_parser!(u32))
        .default_value("200"),
        option(
            id::MAX_ONE_TIME_PREKEYS_PER_DEVICE,
            "max-one-time-prekeys-per-device",
            "MAX_ONE_TIME_PREKEYS_PER_DEVICE",
            "PIGEON_MAX_ONE_TIME_PREKEYS_PER_DEVICE",
            "Most one-time prekeys the node holds for one device (ADR 0014 section 2.7). 1 to \
             100, the wire maximum of one batch",
        )
        .value_parser(value_parser!(u32))
        .default_value("100"),
    ]
}
