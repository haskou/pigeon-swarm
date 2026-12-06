// SPDX-License-Identifier: AGPL-3.0-only
//! What this build of the platform can offer to the key protection of
//! `pigeon-crypto`, read from the compilation target and never from a caller
//! (ADR 0008 section 2.9 rule 1, section 2.5 D3).
//!
//! [`NoPasswordCapability`]: whether the no-password mode exists here (never on
//! mobile or the web; on the desktop only for a key whose adapter reports
//! presence enforced). [`Presence`]: "presence enforced" only when the hardware
//! key's access policy makes the chip require presence at every use, never an
//! app prompt. [`PasswordRule`]: `password_optional` of ADR 0002 section 2.6,
//! narrowed (D3) to desktops with [`PresenceHardware`] (macOS, Windows). The
//! target `cfg` lives here, the only crate with platform `cfg` (ADR 0004);
//! `pigeon-crypto` reads [`NoPasswordCapability::CURRENT`] and re-exports
//! [`PasswordRule`]. Notes: ADR 0008 section 2.10.2, `capability.rs`.

/// The kind of platform this build runs on, as far as key protection cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformClass {
    /// macOS, Windows, Linux and the other native desktop targets.
    Desktop,
    /// The browser (`wasm32`), where the password is mandatory (ADR 0002
    /// section 2.8).
    Web,
    /// iOS and Android, where the password is mandatory in v1 (ADR 0008
    /// section 2.5 D3).
    Mobile,
}

impl PlatformClass {
    /// The class of the target this crate was compiled for.
    pub const CURRENT: Self = if cfg!(target_arch = "wasm32") {
        Self::Web
    } else if cfg!(any(target_os = "ios", target_os = "android")) {
        Self::Mobile
    } else {
        Self::Desktop
    };
}

/// Whether the no-password unlock mode (`pigeon.unlock.nopw.v1`) may be
/// offered on a platform (ADR 0008 section 2.9 rule 1).
///
/// The writer of `pigeon-crypto` consults [`Self::CURRENT`] itself and refuses
/// a no-password wrap where it is [`Self::Unavailable`], whatever the caller
/// says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoPasswordCapability {
    /// Desktop: the mode exists, but only for a key whose adapter reports
    /// "presence enforced" ([`Presence::Enforced`]); the writer refuses a
    /// no-password wrap when the adapter does not report it.
    PresenceEnforcedOnly,
    /// Web and mobile: there is no no-password mode; the password is
    /// mandatory.
    Unavailable,
}

impl NoPasswordCapability {
    /// The capability of `class` (ADR 0008 section 2.9 rule 1 and section 2.5
    /// D3: no no-password mode on the web or on mobile in v1).
    #[must_use]
    pub const fn of(class: PlatformClass) -> Self {
        match class {
            PlatformClass::Desktop => Self::PresenceEnforcedOnly,
            PlatformClass::Web | PlatformClass::Mobile => Self::Unavailable,
        }
    }

    /// The capability of this build.
    pub const CURRENT: Self = Self::of(PlatformClass::CURRENT);
}

/// What a factor adapter reports about the key it uses (ADR 0008 section 2.9
/// rule 1): whether the key's own access policy makes the hardware require
/// user presence at every use (ADR 0008 section 2.5 D3).
///
/// An adapter reports it before any factor call, so the gate can refuse
/// first. Only [`Presence::Enforced`] allows the no-password mode; a
/// `windows-tpm-rsa` key reports it only when it carries the Windows Hello
/// presence policy, and a `linux-tpm` key never allows the mode (a TPM PIN is
/// a password).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// The adapter reports "presence enforced" for this key.
    Enforced,
    /// The adapter does not report "presence enforced" (no policy on the key,
    /// or no adapter at all).
    NotEnforced,
}

/// Whether this platform has hardware that can make a key require user
/// presence at every use (ADR 0008 section 2.5 D3): Touch ID with the Secure
/// Enclave on macOS, Windows Hello on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceHardware {
    /// macOS and Windows.
    Available,
    /// Linux (a TPM PIN is a password, not presence) and every other target.
    Absent,
}

impl PresenceHardware {
    /// The presence hardware of the target this crate was compiled for.
    pub const CURRENT: Self = if cfg!(any(target_os = "macos", target_os = "windows")) {
        Self::Available
    } else {
        Self::Absent
    };
}

/// Whether this platform may write or read a wrap without a password (ADR
/// 0002 section 2.6, `password_optional`): a capability of the platform, not a
/// user choice. `pigeon-crypto` re-exports it as `pigeon_crypto::local_protection::PasswordRule`.
///
/// The writer and the reader of `pigeon-crypto` also consult
/// [`NoPasswordCapability::CURRENT`] themselves (ADR 0008 section 2.9 rule 1):
/// on the web and on mobile the no-password mode is refused even when a caller
/// passes [`PasswordRule::Optional`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordRule {
    /// A desktop with presence hardware: the password is optional (only with
    /// a hardware factor whose key enforces presence).
    Optional,
    /// Linux, mobile and the web in v1: the password is mandatory; no-password
    /// wraps are refused.
    Mandatory,
}

impl PasswordRule {
    /// The rule of a platform of `class` with `hardware` (ADR 0008 section 2.5
    /// D3: optional only where user presence can be enforced, never on Linux,
    /// mobile or the web in v1).
    #[must_use]
    pub const fn of(class: PlatformClass, hardware: PresenceHardware) -> Self {
        match (class, hardware) {
            (PlatformClass::Desktop, PresenceHardware::Available) => Self::Optional,
            (PlatformClass::Desktop, PresenceHardware::Absent)
            | (PlatformClass::Web | PlatformClass::Mobile, _) => Self::Mandatory,
        }
    }

    /// The rule of this build.
    pub const CURRENT: Self = Self::of(PlatformClass::CURRENT, PresenceHardware::CURRENT);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_and_mobile_have_no_no_password_mode() {
        for class in [PlatformClass::Web, PlatformClass::Mobile] {
            assert_eq!(
                NoPasswordCapability::of(class),
                NoPasswordCapability::Unavailable,
                "{class:?}"
            );
        }
    }

    #[test]
    fn the_desktop_offers_no_password_only_with_presence_enforced() {
        assert_eq!(
            NoPasswordCapability::of(PlatformClass::Desktop),
            NoPasswordCapability::PresenceEnforcedOnly
        );
    }

    /// The native test host is a desktop target; the web build is asserted by
    /// the wasm cases of `pigeon-crypto` (`tests/wasm_cases`).
    #[test]
    fn this_native_build_is_a_desktop_with_its_capability() {
        assert_eq!(PlatformClass::CURRENT, PlatformClass::Desktop);
        assert_eq!(
            NoPasswordCapability::CURRENT,
            NoPasswordCapability::of(PlatformClass::CURRENT)
        );
    }

    const ALL_CLASSES: [PlatformClass; 3] = [
        PlatformClass::Desktop,
        PlatformClass::Web,
        PlatformClass::Mobile,
    ];
    const ALL_HARDWARE: [PresenceHardware; 2] =
        [PresenceHardware::Available, PresenceHardware::Absent];

    #[test]
    fn the_password_is_optional_only_on_a_desktop_with_presence_hardware() {
        assert_eq!(
            PasswordRule::of(PlatformClass::Desktop, PresenceHardware::Available),
            PasswordRule::Optional
        );
    }

    #[test]
    fn a_desktop_without_presence_hardware_requires_the_password() {
        assert_eq!(
            PasswordRule::of(PlatformClass::Desktop, PresenceHardware::Absent),
            PasswordRule::Mandatory
        );
    }

    #[test]
    fn web_and_mobile_require_the_password_whatever_their_hardware() {
        for class in [PlatformClass::Web, PlatformClass::Mobile] {
            for hardware in ALL_HARDWARE {
                assert_eq!(
                    PasswordRule::of(class, hardware),
                    PasswordRule::Mandatory,
                    "{class:?} {hardware:?}"
                );
            }
        }
    }

    /// No platform makes the password optional where the writer's own
    /// capability has no no-password mode.
    #[test]
    fn an_optional_password_implies_the_no_password_capability() {
        for class in ALL_CLASSES {
            for hardware in ALL_HARDWARE {
                if PasswordRule::of(class, hardware) == PasswordRule::Optional {
                    assert_eq!(
                        NoPasswordCapability::of(class),
                        NoPasswordCapability::PresenceEnforcedOnly,
                        "{class:?} {hardware:?}"
                    );
                }
            }
        }
    }

    /// The test host is Linux: no presence hardware, so the password is
    /// mandatory (ADR 0008 section 2.5 D3: no no-password mode on Linux).
    #[cfg(target_os = "linux")]
    #[test]
    fn this_linux_build_requires_the_password() {
        assert_eq!(PresenceHardware::CURRENT, PresenceHardware::Absent);
        assert_eq!(PasswordRule::CURRENT, PasswordRule::Mandatory);
    }

    /// A Mac has presence hardware, so the capability of the platform is an
    /// optional password. No presence adapter is built for macOS yet, and the
    /// SDK does not read this constant when it opens a profile: its profile
    /// environment passes [`PasswordRule::Mandatory`] on every target
    /// (`pigeon-sdk`, `profile/environment.rs`).
    #[cfg(target_os = "macos")]
    #[test]
    fn this_macos_build_reports_presence_hardware_and_an_optional_password() {
        assert_eq!(PresenceHardware::CURRENT, PresenceHardware::Available);
        assert_eq!(PasswordRule::CURRENT, PasswordRule::Optional);
    }
}
