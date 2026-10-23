// SPDX-License-Identifier: AGPL-3.0-only
//! Unlock modes, factor kind ids and the pair check of ADR 0008 section 2.9.
//!
//! `check_mode` is the one gate of the writer and the reader (ADR 0002 section
//! 2.6 `check_mode`, extended with the kind by ADR 0008 section 2.9 rule 1). It
//! runs before any Argon2 work, adapter call, HKDF or AEAD.

use super::PasswordRule;
use crate::error::LocalProtectionError;

/// How the wrap key is made (ADR 0008 section 2.9). The byte values are this
/// card's (ADR 0008 leaves the encoding to the wrap format); `0x00` is never
/// valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// `pigeon.unlock.v1`: password and factor.
    PasswordAndFactor,
    /// `pigeon.unlock.nopw.v1`: factor only, desktop, tier T0.
    NoPassword,
    /// `pigeon.unlock.pwonly.v1`: password only, tier T2.
    PasswordOnly,
}

impl Mode {
    pub(crate) const fn byte(self) -> u8 {
        match self {
            Self::PasswordAndFactor => 0x01,
            Self::NoPassword => 0x02,
            Self::PasswordOnly => 0x03,
        }
    }

    pub(crate) const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::PasswordAndFactor),
            0x02 => Some(Self::NoPassword),
            0x03 => Some(Self::PasswordOnly),
            _ => None,
        }
    }

    /// Whether the mode derives from a password (and so has a KDF header).
    pub(crate) const fn takes_password(self) -> bool {
        matches!(self, Self::PasswordAndFactor | Self::PasswordOnly)
    }
}

/// A factor kind id of ADR 0008 section 2.8, as stored in the wrap.
///
/// Only the ids of the table exist; `0x00` and every other byte are refused
/// on read. The named kinds themselves (`FactorKind`) belong to the factor
/// port of `pigeon-platform` (card PS-210 and the binding cards); this type
/// only carries the byte so the wrap can name and authenticate it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FactorKindId(u8);

impl FactorKindId {
    /// `none` (0x20): tier T2, no factor.
    pub(crate) const NONE: Self = Self(0x20);

    /// The T0 hardware kinds: `macos-se`, `windows-tpm`, `windows-tpm-rsa`, `linux-tpm`.
    const HARDWARE: [u8; 4] = [0x01, 0x02, 0x03, 0x04];
    /// The T1 kind `os-keychain`.
    const OS_KEYCHAIN: u8 = 0x10;

    pub(crate) const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01..=0x04 | Self::OS_KEYCHAIN => Some(Self(byte)),
            0x20 => Some(Self::NONE),
            _ => None,
        }
    }

    pub(crate) const fn byte(self) -> u8 {
        self.0
    }

    fn is_hardware(self) -> bool {
        Self::HARDWARE.contains(&self.0)
    }

    fn is_none(self) -> bool {
        self.0 == Self::NONE.0
    }
}

/// The pair check of ADR 0008 section 2.9 rule 1, for the writer and the reader.
///
/// # Errors
///
/// [`LocalProtectionError::ModeNotAllowed`] for: no password where the
/// password is mandatory (web); no password with a T1 or T2 kind; password
/// only with any kind but `0x20`; `0x20` with any mode but password only.
pub(crate) fn check_mode(
    rule: PasswordRule,
    mode: Mode,
    kind: FactorKindId,
) -> Result<(), LocalProtectionError> {
    let allowed = match mode {
        Mode::NoPassword => rule == PasswordRule::Optional && kind.is_hardware(),
        Mode::PasswordAndFactor => !kind.is_none(),
        Mode::PasswordOnly => kind.is_none(),
    };
    if allowed {
        Ok(())
    } else {
        Err(LocalProtectionError::ModeNotAllowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(byte: u8) -> FactorKindId {
        FactorKindId::from_byte(byte).expect("a kind of the table")
    }

    #[test]
    fn only_the_table_ids_are_kinds() {
        for byte in [0x01, 0x02, 0x03, 0x04, 0x10, 0x20] {
            assert_eq!(
                FactorKindId::from_byte(byte).map(FactorKindId::byte),
                Some(byte)
            );
        }
        for byte in (0..=u8::MAX).filter(|b| ![0x01, 0x02, 0x03, 0x04, 0x10, 0x20].contains(b)) {
            assert_eq!(FactorKindId::from_byte(byte), None, "{byte:#04x}");
        }
    }

    #[test]
    fn mode_bytes_round_trip_and_zero_is_no_mode() {
        for mode in [
            Mode::PasswordAndFactor,
            Mode::NoPassword,
            Mode::PasswordOnly,
        ] {
            assert_eq!(Mode::from_byte(mode.byte()), Some(mode));
        }
        assert_eq!(Mode::from_byte(0), None);
        assert_eq!(Mode::from_byte(4), None);
    }

    /// ADR 0008 section 2.9 table, every allowed and refused pair.
    #[test]
    fn only_the_pairs_of_the_table_pass() {
        let optional = PasswordRule::Optional;
        for byte in [0x01, 0x02, 0x03, 0x04, 0x10] {
            assert_eq!(
                check_mode(optional, Mode::PasswordAndFactor, kind(byte)),
                Ok(())
            );
        }
        assert!(check_mode(optional, Mode::PasswordAndFactor, FactorKindId::NONE).is_err());
        for byte in [0x01, 0x02, 0x03, 0x04] {
            assert_eq!(check_mode(optional, Mode::NoPassword, kind(byte)), Ok(()));
        }
        // No password at T1 or T2.
        assert!(check_mode(optional, Mode::NoPassword, kind(0x10)).is_err());
        assert!(check_mode(optional, Mode::NoPassword, FactorKindId::NONE).is_err());
        // Password only is 0x20 only.
        assert_eq!(
            check_mode(optional, Mode::PasswordOnly, FactorKindId::NONE),
            Ok(())
        );
        for byte in [0x01, 0x02, 0x03, 0x04, 0x10] {
            assert!(check_mode(optional, Mode::PasswordOnly, kind(byte)).is_err());
        }
    }

    /// ADR 0002 section 2.6, test `nopw_mode_is_desktop_only`.
    #[test]
    fn nopw_mode_is_desktop_only() {
        let mandatory = PasswordRule::Mandatory;
        for byte in [0x01, 0x02, 0x03, 0x04] {
            assert_eq!(
                check_mode(mandatory, Mode::NoPassword, kind(byte)),
                Err(LocalProtectionError::ModeNotAllowed)
            );
            assert_eq!(
                check_mode(mandatory, Mode::PasswordAndFactor, kind(byte)),
                Ok(())
            );
        }
        assert_eq!(
            check_mode(mandatory, Mode::PasswordOnly, FactorKindId::NONE),
            Ok(())
        );
    }
}
