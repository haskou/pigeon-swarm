// SPDX-License-Identifier: AGPL-3.0-only
//! A messaging target is never handed out, shown or stored (ADR 0021 section 2.16): it has no
//! `encode` (E0599).
use pigeon_sdk::MessagingTarget;

fn hands_out(target: &MessagingTarget) -> Vec<u8> {
    target.encode()
}

fn main() {}
