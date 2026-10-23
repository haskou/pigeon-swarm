// SPDX-License-Identifier: AGPL-3.0-only
//! Create, unlock, raise and re-wrap, for every mode (crate-private).
//!
//! The public functions of `local_protection` are thin entry points over these;
//! the factor modes are reached only from the tests until card PS-210 adds the
//! factor module and its public entry points.

use std::time::Duration;

use pigeon_platform::memory::MemInfo;
use rand09::TryRngCore as _;
use rand09::rngs::OsRng;
use zeroize::Zeroizing;

use super::format::{KeySource, NONCE_LEN, SEALED_LEN, Wrap};
use super::mode::{FactorKindId, Mode, check_mode};
use super::{MonotonicClock, RootKey, UnlockEnvironment, Unlocked, WrappedRootKey, seal};
use crate::error::LocalProtectionError;
use crate::kdf::RamPolicy;
use crate::kdf::combine::{self, FACTOR_LEN, WRAP_KEY_LEN};
use crate::kdf::derivation::pw_key;
use crate::kdf::header::{KdfHeader, SALT_LEN};
use crate::kdf::upgrade::{FLOOR_KIB, plan_upgrade};
use crate::password::Password;
use crate::secret::Secret;

/// A factor value for the factor modes.
///
/// Stand-in until card PS-210 adds `Factor` and `derive_factor` (ADR 0008
/// section 2.7): built only by the tests here, from test bytes. It follows the
/// secret-type rules (zeroizing heap block, no `Debug`, `Clone`, `Serialize`).
pub(crate) struct FactorBytes(Secret<[u8; FACTOR_LEN]>);

impl FactorBytes {
    fn expose(&self) -> &[u8; FACTOR_LEN] {
        self.0.expose()
    }

    #[cfg(test)]
    pub(crate) fn from_test_bytes(bytes: [u8; FACTOR_LEN]) -> Self {
        let mut block = Secret::zeroed();
        block.fill_in_place().copy_from_slice(&bytes);
        Self(block)
    }
}

/// What the user (and the factor port) supplies, one variant per mode.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the factor variants are built by card PS-210")
)]
pub(crate) enum Secrets<'a> {
    /// `pigeon.unlock.v1`.
    PasswordAndFactor {
        password: &'a Password,
        factor: &'a FactorBytes,
    },
    /// `pigeon.unlock.nopw.v1` (desktop, T0).
    NoPassword { factor: &'a FactorBytes },
    /// `pigeon.unlock.pwonly.v1` (T2).
    PasswordOnly { password: &'a Password },
}

impl Secrets<'_> {
    /// Refuses a password that did not come from `Password::for_set` (review
    /// SL-R-PS021 finding 3): called by every write of a new password.
    pub(crate) fn require_new_password(&self) -> Result<(), LocalProtectionError> {
        match self {
            Self::PasswordAndFactor { password, .. } | Self::PasswordOnly { password }
                if !password.is_for_set() =>
            {
                Err(LocalProtectionError::PasswordNotForSet)
            }
            Self::PasswordAndFactor { .. }
            | Self::PasswordOnly { .. }
            | Self::NoPassword { .. } => Ok(()),
        }
    }

    const fn mode(&self) -> Mode {
        match self {
            Self::PasswordAndFactor { .. } => Mode::PasswordAndFactor,
            Self::NoPassword { .. } => Mode::NoPassword,
            Self::PasswordOnly { .. } => Mode::PasswordOnly,
        }
    }
}

/// The parameters of a password-mode re-wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    /// Same `m` and `pinned` as the current wrap (password change).
    Current,
    /// The spec floor with `pinned` set ("Reduce memory use").
    FloorPinned,
}

/// The `none` kind of tier T2.
pub(super) const fn kind_none() -> FactorKindId {
    FactorKindId::NONE
}

/// A new root key under `secrets` at the floor, `pinned` clear.
pub(crate) fn create(
    secrets: &Secrets<'_>,
    kind: FactorKindId,
    environment: &UnlockEnvironment<'_>,
) -> Result<(RootKey, WrappedRootKey), LocalProtectionError> {
    check_mode(environment.password_rule, secrets.mode(), kind)?;
    secrets.require_new_password()?;
    let root_key = RootKey::generate()?;
    let parameters = Parameters {
        mode: secrets.mode(),
        kind,
        memory_kib: FLOOR_KIB,
        pinned: false,
    };
    let (wrapped, _) = write(
        &root_key,
        parameters,
        secrets,
        environment.memory.read(),
        None,
    )?;
    Ok((root_key, wrapped))
}

/// Opens `wrapped`, then tries one raise (ADR 0002 section 2.5).
pub(crate) fn unlock(
    wrapped: &WrappedRootKey,
    secrets: &Secrets<'_>,
    ram: RamPolicy,
    environment: &UnlockEnvironment<'_>,
) -> Result<Unlocked, LocalProtectionError> {
    let wrap = &wrapped.0;
    check_mode(environment.password_rule, wrap.mode, wrap.kind)?;
    let first_reading = environment.memory.read();
    let may_raise = wrap.mode.takes_password()
        && first_reading.is_some()
        && !environment.upgrade_gate.is_taken();
    let clock = may_raise.then_some(environment.clock);
    let (wrap_key, elapsed) = wrap_key(wrap, secrets, first_reading, ram, clock)?;
    let root_key = seal::open(&wrap_key, &wrap.nonce, &wrap.aad(), &wrap.sealed)?;
    drop(wrap_key);
    // `wrap.pinned` is read only now, after the tag verified (section 2.5).
    let raised = elapsed.and_then(|elapsed| {
        raise(
            &root_key,
            wrap,
            secrets,
            elapsed,
            first_reading,
            environment,
        )
    });
    Ok(Unlocked { root_key, raised })
}

/// A password-mode re-wrap: opens `current` with `proving` first (so the
/// root key, `m` and `pinned` come from a wrap whose tag has just verified,
/// ADR 0002 section 2.5), then writes it under `new_secrets` with fresh salt
/// and nonce.
pub(crate) fn rewrap_password(
    current: &WrappedRootKey,
    proving: &Secrets<'_>,
    new_secrets: &Secrets<'_>,
    target: Target,
    environment: &UnlockEnvironment<'_>,
) -> Result<WrappedRootKey, LocalProtectionError> {
    let (wrap, header, root_key) = open_password_wrap(current, proving, new_secrets, environment)?;
    let (memory_kib, pinned) = match target {
        Target::Current => (header.memory_kib(), wrap.pinned),
        Target::FloorPinned => (FLOOR_KIB, true),
    };
    let parameters = Parameters {
        mode: wrap.mode,
        kind: wrap.kind,
        memory_kib,
        pinned,
    };
    write(
        &root_key,
        parameters,
        new_secrets,
        environment.memory.read(),
        None,
    )
    .map(|(wrapped, _)| wrapped)
}

/// "Strengthen now": open `current`, clear `pinned` at the current `m` (timed),
/// then raise once if the machine allows it.
pub(crate) fn strengthen(
    current: &WrappedRootKey,
    secrets: &Secrets<'_>,
    environment: &UnlockEnvironment<'_>,
) -> Result<WrappedRootKey, LocalProtectionError> {
    let (wrap, header, root_key) = open_password_wrap(current, secrets, secrets, environment)?;
    let parameters = Parameters {
        mode: wrap.mode,
        kind: wrap.kind,
        memory_kib: header.memory_kib(),
        pinned: false,
    };
    let reading = environment.memory.read();
    let (unpinned, elapsed) = write(
        &root_key,
        parameters,
        secrets,
        reading,
        Some(environment.clock),
    )?;
    let raised = elapsed.and_then(|elapsed| {
        let target = plan_upgrade(
            header.memory_kib(),
            elapsed,
            environment.memory.read(),
            false,
            environment.budget,
        )?;
        let raised = Parameters {
            memory_kib: target,
            ..parameters
        };
        write(&root_key, raised, secrets, environment.memory.read(), None).ok()
    });
    Ok(raised.map_or(unpinned, |(wrapped, _)| wrapped))
}

/// Opens a password-mode wrap for a re-wrap: allowed pair, a password mode,
/// `proving` and `new_secrets` of that same mode, then the real unlock
/// (always [`RamPolicy::Checked`]: a re-wrap is never the "Try anyway" call).
fn open_password_wrap<'w>(
    current: &'w WrappedRootKey,
    proving: &Secrets<'_>,
    new_secrets: &Secrets<'_>,
    environment: &UnlockEnvironment<'_>,
) -> Result<(&'w Wrap, KdfHeader, RootKey), LocalProtectionError> {
    let wrap = &current.0;
    check_mode(environment.password_rule, wrap.mode, wrap.kind)?;
    let KeySource::Password(header) = wrap.key_source else {
        return Err(LocalProtectionError::InputsDoNotMatchMode);
    };
    if proving.mode() != wrap.mode || new_secrets.mode() != wrap.mode {
        return Err(LocalProtectionError::InputsDoNotMatchMode);
    }
    let (wrap_key, _) = wrap_key(
        wrap,
        proving,
        environment.memory.read(),
        RamPolicy::Checked,
        None,
    )?;
    let root_key = seal::open(&wrap_key, &wrap.nonce, &wrap.aad(), &wrap.sealed)?;
    Ok((wrap, header, root_key))
}

/// One raise attempt after a successful unlock: plan on the first reading,
/// take the process's gate, read again (section 2.5 step 4) and plan on that.
/// Any failure is "no raise", never an unlock failure.
fn raise(
    root_key: &RootKey,
    wrap: &Wrap,
    secrets: &Secrets<'_>,
    elapsed: Duration,
    first_reading: Option<MemInfo>,
    environment: &UnlockEnvironment<'_>,
) -> Option<WrappedRootKey> {
    let KeySource::Password(header) = wrap.key_source else {
        return None;
    };
    let current = header.memory_kib();
    plan_upgrade(
        current,
        elapsed,
        first_reading,
        wrap.pinned,
        environment.budget,
    )?;
    if !environment.upgrade_gate.take() {
        return None;
    }
    let fresh_reading = environment.memory.read();
    let target = plan_upgrade(
        current,
        elapsed,
        fresh_reading,
        wrap.pinned,
        environment.budget,
    )?;
    let parameters = Parameters {
        mode: wrap.mode,
        kind: wrap.kind,
        memory_kib: target,
        pinned: wrap.pinned,
    };
    write(root_key, parameters, secrets, fresh_reading, None)
        .ok()
        .map(|(wrapped, _)| wrapped)
}

/// What a write produces, besides the fresh salt and nonce.
#[derive(Debug, Clone, Copy)]
struct Parameters {
    mode: Mode,
    kind: FactorKindId,
    memory_kib: u32,
    pinned: bool,
}

/// Seals `root_key` under fresh randomness and checks that the result opens
/// again with the same key (ADR 0002 section 2.5 step 5). Always
/// [`RamPolicy::Checked`]: a write is never the "Try anyway" call.
fn write(
    root_key: &RootKey,
    parameters: Parameters,
    secrets: &Secrets<'_>,
    reading: Option<MemInfo>,
    clock: Option<&dyn MonotonicClock>,
) -> Result<(WrappedRootKey, Option<Duration>), LocalProtectionError> {
    let key_source = if parameters.mode.takes_password() {
        KeySource::Password(
            KdfHeader::with_memory(parameters.memory_kib, random()?)
                .map_err(crate::error::KdfError::from)?,
        )
    } else {
        KeySource::NoPassword(random::<SALT_LEN>()?)
    };
    let mut wrap = Wrap {
        mode: parameters.mode,
        kind: parameters.kind,
        pinned: parameters.pinned && parameters.mode.takes_password(),
        key_source,
        nonce: random::<NONCE_LEN>()?,
        sealed: [0; SEALED_LEN],
    };
    let (wrap_key, elapsed) = wrap_key(&wrap, secrets, reading, RamPolicy::Checked, clock)?;
    let aad = wrap.aad();
    wrap.sealed = seal::seal(&wrap_key, &wrap.nonce, &aad, root_key)?;
    let reopened = seal::open(&wrap_key, &wrap.nonce, &aad, &wrap.sealed)?;
    if !reopened.same_as(root_key) {
        return Err(LocalProtectionError::Internal);
    }
    Ok((WrappedRootKey(wrap), elapsed))
}

/// The wrap key of `wrap` from `secrets`, and the Argon2 time when `clock` is
/// given. `secrets` must be of the wrap's mode; the pair was checked before.
fn wrap_key(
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
                combine::password_and_factor(&pw_key, factor.expose())?,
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
            Ok((combine::factor_only(factor.expose(), salt)?, None))
        }
        _ => Err(LocalProtectionError::InputsDoNotMatchMode),
    }
}

/// `N` bytes from the OS CSPRNG (salts and nonces, ADR 0002 section 2.7).
pub(super) fn random<const N: usize>() -> Result<[u8; N], LocalProtectionError> {
    let mut bytes = [0_u8; N];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| LocalProtectionError::Random)?;
    Ok(bytes)
}
