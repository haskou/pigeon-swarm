// SPDX-License-Identifier: AGPL-3.0-only
//! The node of the measurements and the members that write into one of its networks.

use pigeon_proto::mailbox_v1::{Request, limits::MAX_BLOB_BYTES};

use super::super::support::{NOW_MS, flags, with_tokens};
use crate::common::{intro_node::IntroNode, mailbox_owner::Owner};

/// The load of the machine over the last minute, as Linux says it.
pub fn machine_load() -> String {
    let load = std::fs::read_to_string("/proc/loadavg").unwrap();
    load.split(' ').next().unwrap().to_owned()
}

/// The node of the tests with a third network, with its sets open and an admission token
/// for each of `mailboxes` in the first two, and with limits that end no round early.
pub fn measured_node(mailboxes: usize) -> IntroNode {
    let mut flags = flags();
    let mut set = |flag: &str, value: String| {
        let at = flags.iter().position(|have| have == flag).unwrap();
        flags[at + 1] = value;
    };
    set("--private-network", "6f6e65,74776f,7468726565".to_owned());
    set(
        "--private-max-mailboxes",
        format!("6f6e65={mailboxes},74776f={mailboxes}"),
    );
    let more = [
        // One address opens every connection and sends every registration. The shares of
        // the wider sources cannot be under the one of the address.
        "--max-incoming-per-prefix",
        "70",
        "--max-incoming-per-ipv6-48",
        "70",
        "--max-incoming-per-ipv6-32",
        "70",
        "--register-burst-per-prefix",
        "1024",
        "--registers-per-hour-per-prefix",
        "3600",
    ];
    flags.extend(more.map(str::to_owned));
    let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
    let tokens = u8::try_from(mailboxes).unwrap();
    with_tokens(IntroNode::new(&flags), tokens)
}

/// The turns of one member: a blob of the largest size into its mailbox, and then the
/// confirm that deletes it, so that every request commits.
pub struct Turns<'a> {
    member: &'a Owner,
    count: usize,
}

impl<'a> Turns<'a> {
    pub const fn of(member: &'a Owner) -> Self {
        Self { member, count: 0 }
    }

    /// The `Put` and the `ConfirmMailbox` of the next turn.
    pub fn next_requests(&mut self) -> [Request; 2] {
        self.count += 1;
        let turn = u64::try_from(self.count).unwrap();
        let mut blob = vec![7; MAX_BLOB_BYTES];
        blob[..8].copy_from_slice(&turn.to_be_bytes());
        // Each turn is later than the one before, and none is after the clock.
        let at = NOW_MS - 60_000 + turn;
        [
            Request::Put(self.member.put(&blob, at)),
            Request::ConfirmMailbox(self.member.confirm(at, &[&blob])),
        ]
    }

    /// How many turns began.
    pub const fn count(&self) -> usize {
        self.count
    }
}
