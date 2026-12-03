// SPDX-License-Identifier: AGPL-3.0-only
//! The module of the mailbox vault is private (E0603): a caller names no vault, so it
//! reads no mailbox key and wraps no profile in a vault of its own (ADR 0025 section
//! 2.8.4, rule A1).
use pigeon_sdk::mailbox_vault::MailboxVault as _;

fn main() {}
