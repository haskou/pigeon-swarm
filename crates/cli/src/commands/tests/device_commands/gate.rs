// SPDX-License-Identifier: AGPL-3.0-only
//! The gate of `revoke-device` and `publish-device-list`: a key store that
//! cannot answer now, or that lost the key, when the password is checked is its
//! own failure with the retry or restore line, never a wrong password; a
//! refused key wrap is the wrong password.

use pigeon_crypto::{error::LocalProtectionError, factor::FactorError};
use pigeon_platform::{
    error_chain::chain_text,
    keystore::{KeyLossReason, TemporaryReason},
};
use pigeon_sdk::ProfileError;

use crate::{
    commands::{CommandError, revoke_device::wrong_password},
    profile::{ANOTHER_BUILD_TEXT, RESTORE_TEXT, RETRY_TEXT, key_store_text},
};

fn key_store(error: FactorError) -> ProfileError {
    ProfileError::from(LocalProtectionError::Factor(error))
}

#[test]
fn a_key_store_that_cannot_answer_at_the_gate_is_never_a_wrong_password() {
    for (error, text) in [
        (
            FactorError::Temporary(TemporaryReason::ServiceUnavailable),
            RETRY_TEXT,
        ),
        (
            FactorError::Temporary(TemporaryReason::StoreLocked),
            RETRY_TEXT,
        ),
        (
            FactorError::Temporary(TemporaryReason::PermissionDenied),
            ANOTHER_BUILD_TEXT,
        ),
        (
            FactorError::KeyLost(KeyLossReason::KeyMissing),
            RESTORE_TEXT,
        ),
    ] {
        let refused = wrong_password(key_store(error));
        assert!(
            matches!(refused, CommandError::GateUnavailable(_)),
            "{refused:?}"
        );
        assert!(
            chain_text(&refused).starts_with("nothing was signed: "),
            "{refused}"
        );
        assert_eq!(key_store_text(&refused), Some(text), "{refused}");
    }
}

#[test]
fn a_refused_key_wrap_at_the_gate_is_the_wrong_password() {
    let refused = wrong_password(ProfileError::from(LocalProtectionError::Malformed));
    assert!(
        matches!(refused, CommandError::WrongPassword),
        "{refused:?}"
    );
    assert_eq!(
        refused.to_string(),
        "the password is wrong; nothing was signed"
    );
    assert!(matches!(
        wrong_password(ProfileError::AccountMismatch),
        CommandError::Profile(_)
    ));
}
