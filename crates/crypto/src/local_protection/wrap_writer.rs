// SPDX-License-Identifier: AGPL-3.0-only
//! Writing one wrap of the root key, and the wrap key of any wrap
//! (crate-private; split out of `engine` by code review CR-PS235).
//!
//! `write` draws the hedged salt and nonce of ADR 0013 rows 5 and 6, derives
//! the wrap key, seals the root key and checks that the result opens again
//! (ADR 0002 section 2.5 step 5). `wrap_key` is shared with the unlock path.

use std::time::Duration;

use pigeon_platform::capability::NoPasswordCapability;
use pigeon_platform::memory::MemInfo;
use zeroize::Zeroizing;

use super::engine::Secrets;
use super::format::{KeySource, NONCE_LEN, SEALED_LEN, Wrap, preamble_bytes};
use super::hedge_key::HedgeKey;
use super::mode::{FactorKindId, Mode, NoPasswordConditions, check_mode};
use super::{MonotonicClock, PasswordRule, RootKey, WrappedRootKey, seal};
use crate::error::LocalProtectionError;
use crate::kdf::RamPolicy;
use crate::kdf::combine::{self, WRAP_KEY_LEN};
use crate::kdf::derivation::pw_key;
use crate::kdf::header::{KdfHeader, SALT_LEN};
use crate::password::Password;
use crate::random;

/// What a write produces, besides the fresh salt and nonce.
#[derive(Debug, Clone, Copy)]
pub(super) struct Parameters {
    pub(super) mode: Mode,
    pub(super) kind: FactorKindId,
    pub(super) memory_kib: u32,
    pub(super) pinned: bool,
}

/// Seals `root_key` under fresh randomness and checks that the result opens
/// again with the same key (ADR 0002 section 2.5 step 5). Always
/// [`RamPolicy::Checked`]: a write is never the "Try anyway" call.
///
/// The (mode, kind) pair is checked here again, with the caller's `rule`,
/// this build's platform capability and the presence report carried by
/// `secrets`, before any randomness, HKDF or AEAD (defence in depth, ADR 0008
/// section 2.9 rule 1, security-lead PS-307): every caller already checked
/// it, so a refusal here means a caller skipped the gate.
pub(super) fn write(
    root_key: &RootKey,
    parameters: Parameters,
    rule: PasswordRule,
    secrets: &Secrets<'_>,
    reading: Option<MemInfo>,
    clock: Option<&dyn MonotonicClock>,
) -> Result<(WrappedRootKey, Option<Duration>), LocalProtectionError> {
    check_mode(
        NoPasswordConditions {
            rule,
            capability: NoPasswordCapability::CURRENT,
            presence: secrets.presence(),
        },
        parameters.mode,
        parameters.kind,
    )?;
    // ADR 0013 rows 5 and 6: salt and nonce are hedged with `HK`; the salt is
    // bound to the preamble, the nonce to the root key and the full AAD.
    let hedge_key = HedgeKey::derive(root_key)?;
    let pinned = parameters.pinned && parameters.mode.takes_password();
    let preamble = preamble_bytes(parameters.mode, parameters.kind, pinned);
    let mut salt = [0_u8; SALT_LEN];
    random::hedged(
        random::WRAP_SALT_DOMAIN,
        hedge_key.expose(),
        &[],
        &[&preamble],
        &mut salt,
    );
    let key_source = if parameters.mode.takes_password() {
        KeySource::Password(
            KdfHeader::with_memory(parameters.memory_kib, salt)
                .map_err(crate::kdf::KdfError::from)?,
        )
    } else {
        KeySource::NoPassword(salt)
    };
    let mut wrap = Wrap {
        mode: parameters.mode,
        kind: parameters.kind,
        pinned,
        key_source,
        nonce: [0; NONCE_LEN],
        sealed: [0; SEALED_LEN],
    };
    let aad = wrap.aad();
    let prefix = random::length_prefix(&aad).map_err(|_| LocalProtectionError::Internal)?;
    random::hedged(
        random::WRAP_NONCE_DOMAIN,
        hedge_key.expose(),
        root_key.expose(),
        &[&prefix, &aad],
        &mut wrap.nonce,
    );
    drop(hedge_key);
    let (wrap_key, elapsed) = wrap_key(&wrap, secrets, reading, RamPolicy::Checked, clock)?;
    wrap.sealed = seal::seal(&wrap_key, &wrap.nonce, &aad, root_key)?;
    let reopened = seal::open(&wrap_key, &wrap.nonce, &aad, &wrap.sealed)?;
    if !reopened.same_as(root_key) {
        return Err(LocalProtectionError::Internal);
    }
    Ok((WrappedRootKey(wrap), elapsed))
}

/// The wrap key of `wrap` from `secrets`, and the Argon2 time when `clock` is
/// given. `secrets` must be of the wrap's mode; the pair, the platform
/// capability and the presence report were checked before (`check_mode`,
/// ADR 0008 section 2.9 rule 1).
pub(super) fn wrap_key(
    wrap: &Wrap,
    secrets: &Secrets<'_>,
    reading: Option<MemInfo>,
    ram: RamPolicy,
    clock: Option<&dyn MonotonicClock>,
) -> Result<(Zeroizing<[u8; WRAP_KEY_LEN]>, Option<Duration>), LocalProtectionError> {
    let timed_pw_key = |password: &Password, header: &KdfHeader| {
        let started = clock.map(MonotonicClock::now);
        let derived = pw_key(password, header, reading, ram)?;
        let elapsed = clock
            .zip(started)
            .map(|(clock, started)| clock.now().saturating_sub(started));
        Ok::<_, LocalProtectionError>((derived, elapsed))
    };
    match (secrets, &wrap.key_source) {
        (Secrets::PasswordAndFactor { password, factor }, KeySource::Password(header))
            if wrap.mode == Mode::PasswordAndFactor =>
        {
            let (pw_key, elapsed) = timed_pw_key(password, header)?;
            Ok((
                combine::password_and_factor(&pw_key, factor.factor().expose())?,
                elapsed,
            ))
        }
        (Secrets::PasswordOnly { password }, KeySource::Password(header))
            if wrap.mode == Mode::PasswordOnly =>
        {
            let (pw_key, elapsed) = timed_pw_key(password, header)?;
            Ok((combine::password_only(&pw_key)?, elapsed))
        }
        (Secrets::NoPassword { factor }, KeySource::NoPassword(salt))
            if wrap.mode == Mode::NoPassword =>
        {
            Ok((combine::factor_only(factor.factor().expose(), salt)?, None))
        }
        _ => Err(LocalProtectionError::InputsDoNotMatchMode),
    }
}
