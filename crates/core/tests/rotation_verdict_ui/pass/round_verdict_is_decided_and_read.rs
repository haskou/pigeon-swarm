// SPDX-License-Identifier: AGPL-3.0-only
//! The permitted shapes: `due` makes the handles and the verdict of a read, `link` reads a handle,
//! `complete` consumes it, and the accessors read a verdict. The control of the `round_verdict_*`
//! and `due_round_*` failures.
use pigeon_core::rotation::rounds::{RoundRead, RoundTime, complete, due, link};
use pigeon_proto::identity_records::NetworkId;

fn probe(read: &RoundRead, mailboxes: &[NetworkId]) {
    let Ok((verdict, handles)) = due(
        read,
        mailboxes,
        RoundTime {
            now: 1_000,
            maximum: 172_800,
        },
    ) else {
        return;
    };
    if let Some(verdict) = verdict {
        let _ = (
            verdict.subjects().count(),
            verdict.read_bytes(),
            verdict.transition(),
            verdict.next_schedules().count(),
        );
    }
    for round in handles {
        let _ = link(read, &round, 2);
        let _ = complete(read, round);
    }
}

fn main() {}
