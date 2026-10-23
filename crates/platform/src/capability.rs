// SPDX-License-Identifier: AGPL-3.0-only
//! What this build of the platform can offer to the key protection of
//! `pigeon-crypto`, read from the compilation target and never from a caller
//! (ADR 0008 section 2.9 rule 1, section 2.5 D3).
//!
//! - [`NoPasswordCapability`] says whether the no-password unlock mode exists
//!   on this platform at all. Mobile has no no-password mode in v1 (platform
//!   capability, as on the web); on the desktop it exists only for a key whose
//!   adapter reports "presence enforced".
//! - [`Presence`] is what a factor adapter reports about the key it uses: it
//!   says "presence enforced" only when the access policy of the hardware key
//!   (Secure Enclave access control, a Windows Hello key, a TPM policy) makes
//!   the chip require user presence at every use, never a prompt inside the app.
//!
//! The target `cfg` lives here because this crate is the only one with platform
//! `cfg` (ADR 0004); the crypto crate reads [`NoPasswordCapability::CURRENT`].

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
}
