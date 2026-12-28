// SPDX-License-Identifier: AGPL-3.0-only
//! How the root key of a profile is protected (ADR 0008 sections 2.3, 2.8 and
//! 2.9): the level of the wrap's factor kind and its unlock mode.
//!
//! A [`Protection`] is made only from a wrap whose tag verified in this
//! process: the wrap an unlock opened ([`super::UnlockedKind::protection`]) or
//! the wrap a creation just sealed and opened again (`wrap_writer::write`). A
//! [`ClaimedProtection`] is the peek at the cleartext header of a stored wrap
//! ([`super::WrappedRootKey::claimed_protection`]): unauthenticated, it only
//! labels the unlock screen, and nothing converts it into a [`Protection`].
//! Both read the kind byte whole through `FactorKind::from_id`, the one table
//! of the ids (section 2.8), in the one map `level_and_mode`. Neither is a
//! secret, and neither is persisted.

use pigeon_platform::keystore::FactorKind;

use super::format::Wrap;
use super::mode::Mode;

/// The protection level of a factor kind (ADR 0008 section 2.3 table). The
/// client picks the label or warning of the level, and the presence copy of a
/// hardware key by its own target.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionLevel {
    /// Tier T0, kinds `0x02` to `0x05`: a key in the device's hardware.
    Hardware,
    /// Tier T1, kind `os-keychain` (`0x10`): a value in the OS credential
    /// store, protected by the system login.
    SystemLogin,
    /// Tier T2, kind `none` (`0x20`): the password alone.
    PasswordOnly,
}

/// Whether an unlock asks for the password (ADR 0008 section 2.9).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockMode {
    /// The password is asked at every unlock (`pigeon.unlock.v1` and
    /// `pigeon.unlock.pwonly.v1`).
    Password,
    /// No password: a desktop hardware key with user presence
    /// (`pigeon.unlock.nopw.v1`).
    NoPassword,
}

/// The protection of a wrap whose tag verified in this process: what the
/// client tells the user about the open profile (ADR 0008 section 2.3 rules 5
/// and 6). No constructor, `Default` or conversion outside this crate.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection {
    level: ProtectionLevel,
    mode: UnlockMode,
}

impl Protection {
    /// The level of the wrap's factor kind.
    #[must_use]
    pub const fn level(self) -> ProtectionLevel {
        self.level
    }

    /// The unlock mode of the wrap.
    #[must_use]
    pub const fn mode(self) -> UnlockMode {
        self.mode
    }

    /// The protection of `wrap`, which the caller has just opened or sealed and
    /// opened again in this process, so its mode and kind are authenticated.
    pub(super) const fn of_verified(wrap: &Wrap) -> Self {
        let (level, mode) = level_and_mode(wrap);
        Self { level, mode }
    }
}

/// The protection a stored wrap's cleartext header claims, read before any
/// unlock. Unauthenticated: it only labels the unlock screen; an edited header
/// gives another claim here and fails the unlock (ADR 0008 section 2.9 rule 3).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimedProtection {
    level: ProtectionLevel,
    mode: UnlockMode,
}

impl ClaimedProtection {
    /// The level the header's kind byte claims.
    #[must_use]
    pub const fn level(self) -> ProtectionLevel {
        self.level
    }

    /// The unlock mode the header's mode byte claims.
    #[must_use]
    pub const fn mode(self) -> UnlockMode {
        self.mode
    }

    /// The claim of the header of `wrap`, which passed the strict read only.
    pub(super) const fn of_header(wrap: &Wrap) -> Self {
        let (level, mode) = level_and_mode(wrap);
        Self { level, mode }
    }
}

/// The level and mode of the (mode, kind) pair of `wrap` (ADR 0008 sections
/// 2.3 and 2.8). The strict read admits only the kinds of the table; any other
/// byte, and a kind added later, maps to the weakest level, never to a
/// stronger claim.
const fn level_and_mode(wrap: &Wrap) -> (ProtectionLevel, UnlockMode) {
    let level = match FactorKind::from_id(wrap.kind.byte()) {
        Some(
            FactorKind::WindowsTpm
            | FactorKind::WindowsTpmRsa
            | FactorKind::LinuxTpm
            | FactorKind::MacosSeHybrid,
        ) => ProtectionLevel::Hardware,
        Some(FactorKind::OsKeychain) => ProtectionLevel::SystemLogin,
        _ => ProtectionLevel::PasswordOnly,
    };
    let mode = match wrap.mode {
        Mode::NoPassword => UnlockMode::NoPassword,
        Mode::PasswordAndFactor | Mode::PasswordOnly => UnlockMode::Password,
    };
    (level, mode)
}

#[cfg(test)]
mod tests;
