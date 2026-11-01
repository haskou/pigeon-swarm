// SPDX-License-Identifier: AGPL-3.0-only
//! The arguments of what the node admits and hands out: new mailboxes and
//! one-time prekeys.

use clap::{Arg, ArgAction, value_parser};

use super::super::{builder::option, id};

/// `--allow-new-mailboxes` and `--max-mailboxes`.
pub(super) fn mailbox_arguments() -> [Arg; 2] {
    [
        option(
            id::ALLOW_NEW_MAILBOXES,
            "allow-new-mailboxes",
            "ALLOW_NEW_MAILBOXES",
            "PIGEON_ALLOW_NEW_MAILBOXES",
            "Allow identities to register new mailboxes through this node (spec §4.5). Off \
             unless set: a node whose owner did not opt in registers nobody. Needs \
             `--max-mailboxes`",
        )
        .action(ArgAction::SetTrue),
        option(
            id::MAX_MAILBOXES,
            "max-mailboxes",
            "MAX_MAILBOXES",
            "PIGEON_MAX_MAILBOXES",
            "Most mailboxes the node keeps. Over it a new registration gets an explicit quota \
             error and no mailbox is removed. No default: the spec gives no number, so the \
             owner must choose one; required with `--allow-new-mailboxes` and meaningless \
             without it",
        )
        .value_parser(value_parser!(u64)),
    ]
}

/// The one-time prekey limits (ADR 0014 section 2.7).
pub(super) fn prekey_arguments() -> [Arg; 4] {
    [
        option(
            id::PREKEY_REQUESTER_PER_HOUR,
            "prekey-requester-per-hour",
            "PREKEY_REQUESTER_PER_HOUR",
            "PIGEON_PREKEY_REQUESTER_PER_HOUR",
            "One-time prekeys one requester (source prefix) may take per hour from one device \
             (user decision 2026-10-24, ADR 0014 section 2.7). 1 to 60",
        )
        .value_parser(value_parser!(u32))
        .default_value("10"),
        option(
            id::PREKEY_REQUESTER_BURST,
            "prekey-requester-burst",
            "PREKEY_REQUESTER_BURST",
            "PIGEON_PREKEY_REQUESTER_BURST",
            "One-time prekeys one requester may take from one device at once after being idle \
             (user decision 2026-10-24). 1 to 20, at most `--prekey-requester-per-hour`",
        )
        .value_parser(value_parser!(u32))
        .default_value("5"),
        option(
            id::PREKEY_TARGET_PER_HOUR,
            "prekey-target-per-hour",
            "PREKEY_TARGET_PER_HOUR",
            "PIGEON_PREKEY_TARGET_PER_HOUR",
            "One-time prekeys handed out per hour for one device, over all requesters (user \
             decision 2026-10-24). 1 to 1000, at least `--prekey-requester-per-hour`. At a \
             limit the bundle is served without a one-time prekey",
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
