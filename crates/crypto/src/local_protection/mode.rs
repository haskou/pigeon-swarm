// SPDX-License-Identifier: AGPL-3.0-only
//! Unlock modes, factor kind ids and the pair check of ADR 0008 section 2.9.
//!
//! `check_mode` is the one gate of the writer and the reader (ADR 0002 section
//! 2.6 `check_mode`, extended with the kind by ADR 0008 section 2.9 rule 1). It
//! runs before any Argon2 work, adapter call, HKDF or AEAD.
//!
//! The no-password mode needs three things besides the pair
//! (ADR 0008 section 2.5 D3, section 2.9 rule 1): a platform where the
//! password is optional, a platform capability that offers the mode
//! ([`NoPasswordCapability`], which says it is unavailable on the web and on
//! mobile) and an adapter that reports "presence enforced" for the key it uses
//! ([`Presence`]). `0x04` (`linux-tpm`) and `0x05` (`macos-se-hybrid`) never go
//! without a password.

use pigeon_platform::capability::{NoPasswordCapability, Presence};
use pigeon_platform::keystore::FactorKind;

use super::PasswordRule;
use crate::error::LocalProtectionError;

/// How the wrap key is made (ADR 0008 section 2.9). The byte values are the
/// wrap format's (ADR 0008 leaves the encoding to it); `0x00` is never valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// `pigeon.unlock.v1`: password and factor.
    PasswordAndFactor,
    /// `pigeon.unlock.nopw.v1`: factor only, desktop, tier T0, user presence
    /// enforced by the hardware key.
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
/// port of `pigeon-platform`, whose
/// `FactorKind::from_id` is the one table of the ids; this type only carries
/// the byte so the wrap can name and authenticate it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FactorKindId(u8);

impl FactorKindId {
    /// `none` (0x20): tier T2, no factor.
    pub(crate) const NONE: Self = Self(FactorKind::None.id());

    /// The T0 kinds that may go without a password when their key enforces
    /// presence: `windows-tpm` (0x02) and `windows-tpm-rsa` (0x03, only with the
    /// Windows Hello presence policy). Not `linux-tpm` (0x04): it has no
    /// presence prompt, and a TPM PIN is a password. Not `macos-se-hybrid`
    /// (0x05): no way to read the policy of its key back is known (ADR 0008
    /// section 2.9 rule 1).
    const NO_PASSWORD_KINDS: [u8; 2] =
        [FactorKind::WindowsTpm.id(), FactorKind::WindowsTpmRsa.id()];

    /// The kind of `byte`, or `None` for every byte outside the table, read
    /// from `FactorKind::from_id` so the ids exist once (ADR 0008 section 2.8).
    pub(crate) const fn from_byte(byte: u8) -> Option<Self> {
        match FactorKind::from_id(byte) {
            Some(kind) => Some(Self(kind.id())),
            None => None,
        }
    }

    pub(crate) const fn byte(self) -> u8 {
        self.0
    }

    fn may_go_without_password(self) -> bool {
        Self::NO_PASSWORD_KINDS.contains(&self.0)
    }

    /// Whether this is `none` (tier T2): no factor and no locator.
    pub(crate) const fn is_none(self) -> bool {
        self.0 == Self::NONE.0
    }

    /// Whether this kind has a locator file (ADR 0008 section 2.10): the T0
    /// kinds and T1, every kind but `none`.
    pub(crate) const fn has_locator(self) -> bool {
        !self.is_none()
    }
}

/// What, besides the (mode, kind) pair, decides whether the no-password mode
/// may be written or read (ADR 0008 section 2.9 rule 1). Only the no-password
/// mode looks at it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoPasswordConditions {
    /// The caller's platform rule (ADR 0002 section 2.6).
    pub(crate) rule: PasswordRule,
    /// This build's platform capability, read by the engine itself and never
    /// taken from the caller.
    pub(crate) capability: NoPasswordCapability,
    /// What the factor adapter reports for the key it uses, asked before any
    /// factor call; [`Presence::NotEnforced`] when no adapter reported.
    pub(crate) presence: Presence,
}

/// The pair check of ADR 0008 section 2.9 rule 1, for the writer and the reader.
///
/// # Errors
///
/// [`LocalProtectionError::ModeNotAllowed`] for: no password where the
/// password is mandatory (web) or where the platform capability has no
/// no-password mode (web, mobile); no password with a T1 or T2 kind or with
/// `0x04` or `0x05`; no password unless the adapter reports "presence
/// enforced" (so `0x03` only with the Windows Hello presence policy); password
/// only with any kind but `0x20`; `0x20` with any mode but password only.
pub(crate) fn check_mode(
    conditions: NoPasswordConditions,
    mode: Mode,
    kind: FactorKindId,
) -> Result<(), LocalProtectionError> {
    let allowed = match mode {
        Mode::NoPassword => no_password_allowed(conditions, kind),
        Mode::PasswordAndFactor => !kind.is_none(),
        Mode::PasswordOnly => kind.is_none(),
    };
    if allowed {
        Ok(())
    } else {
        Err(LocalProtectionError::ModeNotAllowed)
    }
}

/// The no-password row of the ADR 0008 section 2.9 table, with rule 1.
fn no_password_allowed(conditions: NoPasswordConditions, kind: FactorKindId) -> bool {
    let NoPasswordConditions {
        rule,
        capability,
        presence,
    } = conditions;
    rule == PasswordRule::Optional
        && capability == NoPasswordCapability::PresenceEnforcedOnly
        && presence == Presence::Enforced
        && kind.may_go_without_password()
}

#[cfg(test)]
mod tests {
    use pigeon_platform::capability::PlatformClass;

    use super::*;
    use crate::local_protection::{factor_kind_has_locator, factor_kind_is_none};

    const ALL_KINDS: [u8; 6] = [0x02, 0x03, 0x04, 0x05, 0x10, 0x20];

    fn kind(byte: u8) -> FactorKindId {
        FactorKindId::from_byte(byte).expect("a kind of the table")
    }

    /// A desktop whose adapter reports "presence enforced": the only
    /// conditions under which no password may be allowed.
    const DESKTOP_WITH_PRESENCE: NoPasswordConditions = NoPasswordConditions {
        rule: PasswordRule::Optional,
        capability: NoPasswordCapability::PresenceEnforcedOnly,
        presence: Presence::Enforced,
    };

    fn refused(conditions: NoPasswordConditions, mode: Mode, byte: u8) -> bool {
        check_mode(conditions, mode, kind(byte)) == Err(LocalProtectionError::ModeNotAllowed)
    }

    #[test]
    fn only_the_table_ids_are_kinds() {
        for byte in ALL_KINDS {
            assert_eq!(
                FactorKindId::from_byte(byte).map(FactorKindId::byte),
                Some(byte)
            );
        }
        for byte in (0..=u8::MAX).filter(|b| !ALL_KINDS.contains(b)) {
            assert_eq!(FactorKindId::from_byte(byte), None, "{byte:#04x}");
        }
    }

    /// ADR 0008 sections 2.8 and 2.10: the T0 kinds and T1 have a locator.
    #[test]
    fn the_t0_and_t1_kinds_have_a_locator() {
        for byte in [0x02, 0x03, 0x04, 0x05, 0x10] {
            assert!(factor_kind_has_locator(byte), "{byte:#04x}");
        }
    }

    #[test]
    fn none_and_the_bytes_outside_the_table_have_no_locator() {
        for byte in (0..=u8::MAX).filter(|b| ![0x02, 0x03, 0x04, 0x05, 0x10].contains(b)) {
            assert!(!factor_kind_has_locator(byte), "{byte:#04x}");
        }
    }

    #[test]
    fn only_0x20_is_the_kind_none() {
        assert!(factor_kind_is_none(0x20));
        for byte in (0..=u8::MAX).filter(|b| *b != 0x20) {
            assert!(!factor_kind_is_none(byte), "{byte:#04x}");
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

    /// ADR 0008 section 2.9 table: every allowed and
    /// refused pair under the most permissive conditions.
    #[test]
    fn only_the_pairs_of_the_table_pass() {
        let conditions = DESKTOP_WITH_PRESENCE;
        for byte in [0x02, 0x03, 0x04, 0x05, 0x10] {
            assert_eq!(
                check_mode(conditions, Mode::PasswordAndFactor, kind(byte)),
                Ok(())
            );
        }
        assert!(refused(conditions, Mode::PasswordAndFactor, 0x20));
        for byte in [0x02, 0x03] {
            assert_eq!(check_mode(conditions, Mode::NoPassword, kind(byte)), Ok(()));
        }
        // No password with `linux-tpm` or a hybrid key, at T1 or at T2.
        for byte in [0x04, 0x05, 0x10, 0x20] {
            assert!(refused(conditions, Mode::NoPassword, byte), "{byte:#04x}");
        }
        // Password only is 0x20 only.
        assert_eq!(
            check_mode(conditions, Mode::PasswordOnly, FactorKindId::NONE),
            Ok(())
        );
        for byte in [0x02, 0x03, 0x04, 0x05, 0x10] {
            assert!(refused(conditions, Mode::PasswordOnly, byte));
        }
    }

    /// ADR 0008 section 2.9 rule 1: `linux-tpm` has no presence
    /// prompt, so no adapter report can make it go without a password.
    #[test]
    fn no_password_is_refused_for_linux_tpm_even_with_presence_enforced() {
        assert!(refused(DESKTOP_WITH_PRESENCE, Mode::NoPassword, 0x04));
    }

    /// `macos-se-hybrid` always asks for the password: no report of its adapter
    /// changes that, while its password mode is allowed.
    #[test]
    fn no_password_is_refused_for_a_hybrid_key_even_with_presence_enforced() {
        assert_eq!(
            check_mode(DESKTOP_WITH_PRESENCE, Mode::PasswordAndFactor, kind(0x05)),
            Ok(())
        );
        assert!(refused(DESKTOP_WITH_PRESENCE, Mode::NoPassword, 0x05));
    }

    /// ADR 0008 section 2.9 rule 1: `windows-tpm-rsa` goes without a
    /// password only when its key carries the Windows Hello presence policy,
    /// which the adapter reports as "presence enforced".
    #[test]
    fn no_password_with_windows_tpm_rsa_needs_the_hello_presence_policy() {
        let without_policy = NoPasswordConditions {
            presence: Presence::NotEnforced,
            ..DESKTOP_WITH_PRESENCE
        };
        assert!(refused(without_policy, Mode::NoPassword, 0x03));
        assert_eq!(
            check_mode(DESKTOP_WITH_PRESENCE, Mode::NoPassword, kind(0x03)),
            Ok(())
        );
    }

    /// ADR 0008 section 2.5 D3: every no-password kind needs "presence
    /// enforced" from its adapter.
    #[test]
    fn no_password_is_refused_for_every_kind_without_presence_enforced() {
        let not_enforced = NoPasswordConditions {
            presence: Presence::NotEnforced,
            ..DESKTOP_WITH_PRESENCE
        };
        for byte in ALL_KINDS {
            assert!(refused(not_enforced, Mode::NoPassword, byte), "{byte:#04x}");
        }
    }

    /// ADR 0002 section 2.6, test `nopw_mode_is_desktop_only`: the web's
    /// mandatory password refuses the mode, whatever the capability and the
    /// adapter say.
    #[test]
    fn nopw_mode_is_desktop_only() {
        let web = NoPasswordConditions {
            rule: PasswordRule::Mandatory,
            ..DESKTOP_WITH_PRESENCE
        };
        for byte in [0x02, 0x03, 0x04, 0x05] {
            assert!(refused(web, Mode::NoPassword, byte));
            assert_eq!(check_mode(web, Mode::PasswordAndFactor, kind(byte)), Ok(()));
        }
        assert_eq!(
            check_mode(web, Mode::PasswordOnly, FactorKindId::NONE),
            Ok(())
        );
    }

    /// ADR 0008 section 2.9 rule 1: mobile and the web have no
    /// no-password mode (platform capability). The capability wins over a
    /// caller that says the password is optional.
    #[test]
    fn the_platform_capability_refuses_no_password_on_web_and_mobile() {
        for class in [PlatformClass::Web, PlatformClass::Mobile] {
            let conditions = NoPasswordConditions {
                capability: NoPasswordCapability::of(class),
                ..DESKTOP_WITH_PRESENCE
            };
            for byte in ALL_KINDS {
                assert!(
                    refused(conditions, Mode::NoPassword, byte),
                    "{class:?} {byte:#04x}"
                );
            }
        }
    }

    /// The password modes do not depend on the platform capability or on the
    /// adapter's presence report: only their pair decides.
    #[test]
    fn the_password_modes_ignore_the_no_password_conditions() {
        let strictest = NoPasswordConditions {
            rule: PasswordRule::Mandatory,
            capability: NoPasswordCapability::Unavailable,
            presence: Presence::NotEnforced,
        };
        for mode in [Mode::PasswordAndFactor, Mode::PasswordOnly] {
            for byte in ALL_KINDS {
                assert_eq!(
                    check_mode(strictest, mode, kind(byte)),
                    check_mode(DESKTOP_WITH_PRESENCE, mode, kind(byte)),
                    "{mode:?} {byte:#04x}"
                );
            }
        }
    }

    /// Every combination of conditions and kinds: no password passes exactly
    /// for an optional password, a desktop capability, "presence enforced"
    /// and the kind 0x02 or 0x03.
    #[test]
    fn no_password_passes_only_when_every_condition_holds() {
        for rule in [PasswordRule::Optional, PasswordRule::Mandatory] {
            for capability in [
                NoPasswordCapability::PresenceEnforcedOnly,
                NoPasswordCapability::Unavailable,
            ] {
                for presence in [Presence::Enforced, Presence::NotEnforced] {
                    let conditions = NoPasswordConditions {
                        rule,
                        capability,
                        presence,
                    };
                    for byte in ALL_KINDS {
                        let expected =
                            conditions == DESKTOP_WITH_PRESENCE && [0x02, 0x03].contains(&byte);
                        assert_eq!(
                            check_mode(conditions, Mode::NoPassword, kind(byte)).is_ok(),
                            expected,
                            "{conditions:?} {byte:#04x}"
                        );
                    }
                }
            }
        }
    }
}
