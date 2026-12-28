// SPDX-License-Identifier: AGPL-3.0-only
//! The existing root key of a password-only profile, opened to be wrapped under
//! a factor: what the move onto T1 and the move onto a new hardware key share.
//!
//! The order is fixed: a current wrap of mode password only and kind `none`,
//! every other wrap refused before Argon2; the proving open with the password,
//! as a password change (ADR 0002 section 2.7), never the raise path or the
//! upgrade gate; then the wrapped database key opens under that root key.

use crate::error::LocalProtectionError;
use crate::local_protection::database_key::{WrappedDatabaseKey, open_database_key};
use crate::local_protection::engine::{self, Carried};
use crate::local_protection::mode::{FactorKindId, Mode};
use crate::local_protection::{RootKey, UnlockEnvironment, WrappedRootKey};
use crate::password::Password;

/// The root key of `current`, with the `m` and the authenticated `pinned` its
/// new wrap carries, in the order of the module documentation.
///
/// # Errors
///
/// [`LocalProtectionError::InputsDoNotMatchMode`] when `current` is not a
/// password-only wrap of kind `none`; the errors of the proving open;
/// [`LocalProtectionError::DatabaseKeyOfAnotherRootKey`] when `database_key`
/// does not open under the root key.
pub(super) fn open_existing_root_key(
    current: &WrappedRootKey,
    database_key: &WrappedDatabaseKey,
    password: &Password,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, Carried), LocalProtectionError> {
    require_password_only(current)?;
    let (root_key, carried) = engine::open_password_only(current, password, environment)?;
    check_database_key(&root_key, database_key)?;
    Ok((root_key, carried))
}

/// The pair of the current wrap: mode password only and kind `none`
/// (tier T2), read from the strictly decoded wrap before any derivation. The
/// proving open checks the pair again with the mode gate.
fn require_password_only(current: &WrappedRootKey) -> Result<(), LocalProtectionError> {
    let wrap = &current.0;
    if wrap.mode == Mode::PasswordOnly && wrap.kind == FactorKindId::NONE {
        Ok(())
    } else {
        Err(LocalProtectionError::InputsDoNotMatchMode)
    }
}

/// `database_key` opens under `root_key`, so the root key is the one
/// of this profile; the opened key is dropped (and zeroized) at once. A tag
/// that does not verify is [`LocalProtectionError::DatabaseKeyOfAnotherRootKey`]:
/// the password was right, the pair of files is not.
fn check_database_key(
    root_key: &RootKey,
    database_key: &WrappedDatabaseKey,
) -> Result<(), LocalProtectionError> {
    match open_database_key(root_key, database_key) {
        Ok(opened) => {
            drop(opened);
            Ok(())
        }
        Err(LocalProtectionError::WrongPasswordOrFactor) => {
            Err(LocalProtectionError::DatabaseKeyOfAnotherRootKey)
        }
        Err(other) => Err(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::cost::KdfCost;
    use crate::local_protection::format::{KeySource, Wrap};

    /// A wrap that names `mode` and `kind`. The check reads only this pair, so
    /// nothing is sealed.
    fn wrap_of(mode: Mode, kind: FactorKindId) -> WrappedRootKey {
        let header = KdfCost::PRODUCTION
            .write_header(262_144, [7; 16])
            .expect("the floor");
        WrappedRootKey(Wrap {
            mode,
            kind,
            pinned: false,
            key_source: KeySource::Password(header),
            nonce: [1; 12],
            sealed: [2; 48],
        })
    }

    /// Both halves of the pair are needed: the mode alone, or the kind alone, is
    /// refused here and never reaches Argon2.
    #[test]
    fn only_the_password_only_mode_with_kind_none_is_moved() {
        let hardware = FactorKindId::from_byte(0x05).expect("a hardware kind");
        for (mode, kind, moved) in [
            (Mode::PasswordOnly, FactorKindId::NONE, true),
            (Mode::PasswordOnly, hardware, false),
            (Mode::PasswordAndFactor, FactorKindId::NONE, false),
            (Mode::PasswordAndFactor, hardware, false),
        ] {
            let refusal = (!moved).then_some(LocalProtectionError::InputsDoNotMatchMode);
            assert_eq!(
                require_password_only(&wrap_of(mode, kind)).err(),
                refusal,
                "{mode:?} {:#04x}",
                kind.byte()
            );
        }
    }
}
