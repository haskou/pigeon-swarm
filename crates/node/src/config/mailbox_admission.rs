// SPDX-License-Identifier: AGPL-3.0-only
//! The flags of the admission of new mailboxes (ADR 0021 section 2.3.1):
//! `--mailbox-admission`, `--max-mailboxes` and `--mailbox-prefix-divisor`,
//! validated together at start-up like the other limits.
//!
//! The mode says how a mailbox the node does not hold comes in: `closed` (none,
//! the default), `token` (one single-use token the owner issued per mailbox) or
//! `open` (anyone, one source key at most its share). The two other flags only
//! mean something with a mode that admits: a quota without one, or a mode
//! without a quota, stops the start.

use std::num::NonZeroU64;

use clap::{Arg, ArgMatches, value_parser};

use super::{
    builder::{ExtractError, option, optional, required},
    id,
};
use crate::registration::{
    AdmissionPolicy,
    prefix_share::{MAX_PREFIX_DIVISOR, MIN_PREFIX_DIVISOR, PrefixDivisor},
};

/// How a mailbox the node does not hold comes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MailboxAdmissionMode {
    /// None: the node registers nobody new.
    #[default]
    Closed,
    /// One single-use admission token per new mailbox, issued by the owner.
    Token,
    /// Anyone, until the quota, one source key at most its share.
    Open,
}

impl MailboxAdmissionMode {
    /// The word of the flag.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Token => "token",
            Self::Open => "open",
        }
    }

    /// Whether the node admits new mailboxes at all (`token` or `open`).
    #[must_use]
    pub const fn admits(self) -> bool {
        !matches!(self, Self::Closed)
    }

    /// The mode written as the flag takes it: `closed`, `token` or `open`, in
    /// lower case.
    ///
    /// # Errors
    /// A message that lists the three words, for any other text.
    pub fn parse(text: &str) -> Result<Self, String> {
        [Self::Closed, Self::Token, Self::Open]
            .into_iter()
            .find(|mode| mode.word() == text)
            .ok_or_else(|| "expected closed, token or open".to_owned())
    }
}

/// Why the flags of the admission of new mailboxes do not make a policy. The
/// text names the flag, never a value that was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MailboxAdmissionError {
    /// `--max-mailboxes` is zero.
    #[error("--max-mailboxes must be greater than zero")]
    ZeroQuota,
    /// A mode that admits has no quota (there is no default quota).
    #[error("--mailbox-admission token and open need --max-mailboxes (no default quota)")]
    MissingQuota,
    /// A quota with the mode `closed` would be ignored in silence.
    #[error("--max-mailboxes has no effect with --mailbox-admission closed")]
    QuotaWithoutAdmission,
    /// The divisor is outside its range.
    #[error("--mailbox-prefix-divisor must be {MIN_PREFIX_DIVISOR} to {MAX_PREFIX_DIVISOR}")]
    DivisorOutOfRange,
}

/// The raw flags; [`MailboxAdmissionArgs::policy`] turns them into the policy
/// once [`MailboxAdmissionArgs::validate`] accepted them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxAdmissionArgs {
    /// How a new mailbox comes in. `closed` unless set: a node whose owner did
    /// not opt in registers nobody.
    pub mode: MailboxAdmissionMode,

    /// Most mailboxes the node keeps. Over it a new registration gets an
    /// explicit quota error and no mailbox is removed. No default: no number is
    /// decided, so the owner must choose one; required with `token` and `open`
    /// and meaningless with `closed`.
    pub max_mailboxes: Option<u64>,

    /// What `--max-mailboxes` is divided by to give one source key its share on
    /// an `open` node (ADR 0021 section 2.14.1). Unused by the other modes.
    pub prefix_divisor: u32,
}

impl Default for MailboxAdmissionArgs {
    fn default() -> Self {
        Self {
            mode: MailboxAdmissionMode::Closed,
            max_mailboxes: None,
            prefix_divisor: PrefixDivisor::DEFAULT.get(),
        }
    }
}

impl MailboxAdmissionArgs {
    /// The arguments of these flags, in the order of the help. The three are
    /// global: `admission-token issue` reads the mode and the quota too.
    pub(super) fn arguments() -> [Arg; 3] {
        [
            option(
                id::MAILBOX_ADMISSION,
                "mailbox-admission",
                "MODE",
                "PIGEON_MAILBOX_ADMISSION",
                "How a mailbox this node does not hold comes in (ADR 0021 section 2.3.1): \
                 `closed` (none, the default), `token` (one single-use admission token that \
                 `admission-token issue` makes, per mailbox) or `open` (anyone, one source key \
                 at most its share). `token` and `open` need `--max-mailboxes`",
            )
            .value_parser(MailboxAdmissionMode::parse)
            .global(true)
            .default_value("closed"),
            option(
                id::MAX_MAILBOXES,
                "max-mailboxes",
                "MAX_MAILBOXES",
                "PIGEON_MAX_MAILBOXES",
                "Most mailboxes the node keeps. Over it a new registration gets an explicit \
                 quota error and no mailbox is removed. No default: no number is decided, so \
                 the owner must choose one; required with `--mailbox-admission token` and \
                 `open`, meaningless with `closed`",
            )
            .value_parser(value_parser!(u64))
            .global(true),
            option(
                id::MAILBOX_PREFIX_DIVISOR,
                "mailbox-prefix-divisor",
                "DIVISOR",
                "PIGEON_MAILBOX_PREFIX_DIVISOR",
                "On an `open` node one source key may hold at most `--max-mailboxes` divided \
                 by this number of mailboxes, and never fewer than 8. 2 to 1024",
            )
            .value_parser(value_parser!(u32))
            .global(true)
            .default_value("64"),
        ]
    }

    /// The flags as the command line gave them.
    pub(super) fn from_matches(matches: &mut ArgMatches) -> Result<Self, ExtractError> {
        Ok(Self {
            mode: required::<MailboxAdmissionMode>(matches, id::MAILBOX_ADMISSION)?,
            max_mailboxes: optional::<u64>(matches, id::MAX_MAILBOXES)?,
            prefix_divisor: required::<u32>(matches, id::MAILBOX_PREFIX_DIVISOR)?,
        })
    }

    /// Refuses flags that cannot work together.
    ///
    /// # Errors
    /// [`MailboxAdmissionError`] naming the flag.
    pub fn validate(&self) -> Result<(), MailboxAdmissionError> {
        PrefixDivisor::new(self.prefix_divisor)
            .map_err(|_| MailboxAdmissionError::DivisorOutOfRange)?;
        match (self.mode, self.max_mailboxes) {
            (_, Some(0)) => Err(MailboxAdmissionError::ZeroQuota),
            (MailboxAdmissionMode::Closed, Some(_)) => {
                Err(MailboxAdmissionError::QuotaWithoutAdmission)
            }
            (MailboxAdmissionMode::Token | MailboxAdmissionMode::Open, None) => {
                Err(MailboxAdmissionError::MissingQuota)
            }
            _ => Ok(()),
        }
    }

    /// Who may register new mailboxes. [`AdmissionPolicy::Closed`] unless the
    /// flags are valid and the mode admits: a value that cannot work closes the
    /// node, never opens it.
    #[must_use]
    pub fn policy(&self) -> AdmissionPolicy {
        let Some(max_mailboxes) = self.max_mailboxes.and_then(NonZeroU64::new) else {
            return AdmissionPolicy::Closed;
        };
        match self.mode {
            MailboxAdmissionMode::Closed => AdmissionPolicy::Closed,
            MailboxAdmissionMode::Token => AdmissionPolicy::Token { max_mailboxes },
            MailboxAdmissionMode::Open => PrefixDivisor::new(self.prefix_divisor).map_or(
                AdmissionPolicy::Closed,
                |prefix_divisor| AdmissionPolicy::Open {
                    max_mailboxes,
                    prefix_divisor,
                },
            ),
        }
    }
}

#[cfg(test)]
mod tests;
