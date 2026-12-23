// SPDX-License-Identifier: AGPL-3.0-only
//! The macOS half of the adapter: [`KeychainCalls`] over the safe typed functions of the leaf
//! `pigeon-macos` (ADR 0004 section 15), the boot tag of this boot, and the port functions of
//! `os_keychain.rs`, which run the driver on the pinned keychain within the bounds of the store.
//! Every answer is translated as it came; the driver decides.
//!
//! The keychain is the login keychain file of the effective user, with the home from the
//! password entry of the effective uid (never `$HOME`), opened by path on the worker of the
//! operation at its first keychain call. User interaction is turned off once per process,
//! before the first keychain call, and never turned back on.

use std::cell::OnceCell;
use std::num::NonZeroU8;
use std::path::PathBuf;
use std::sync::OnceLock;

use pigeon_macos::keychain::{
    CallError, ItemAttributes, Keychain, Search, StoredValue as LeafValue, interaction_allowed,
    turn_interaction_off,
};

use super::boot::tag_of_boot_session;
use super::classify::{ADAPTER_FAULT, CallFailure};
use super::driver;
use super::seam::{KeychainCalls, KeychainFile, KeychainStatus, Kind, StoredValue};
use super::worker::Bounds;
use crate::keystore::t1_name::{BootTag, name_boot};
use crate::keystore::{
    Availability, FactorSourceError, HardwareInput, KeyLocator, NameBoot, PreparedLocator,
    RawOutput, RecordedAttempt, Removal, T1Value,
};

/// The login keychain below the home folder.
const LOGIN_KEYCHAIN: &str = "Library/Keychains/login.keychain-db";

/// Whether user interaction was turned off for the process, and the answer of that call.
static INTERACTION_OFF: OnceLock<Result<(), CallError>> = OnceLock::new();

fn failure_of(error: CallError) -> CallFailure {
    match error {
        CallError::Status(status) => CallFailure::Status(status.code()),
        CallError::Malformed => CallFailure::Malformed,
    }
}

/// The pinned login keychain of the effective user, opened at its first call.
pub(super) struct PinnedKeychain {
    path: Option<PathBuf>,
    keychain: OnceCell<Keychain>,
}

impl PinnedKeychain {
    /// The pinned keychain of this process; nothing is opened yet.
    pub(super) fn of_the_effective_user() -> Self {
        let path = pigeon_macos::user::home_of_effective_user()
            .ok()
            .map(|home| home.join(LOGIN_KEYCHAIN));
        Self {
            path,
            keychain: OnceCell::new(),
        }
    }

    fn keychain(&self) -> Result<&Keychain, CallFailure> {
        if let Some(keychain) = self.keychain.get() {
            return Ok(keychain);
        }
        let path = self.path.as_deref().ok_or(CallFailure::Malformed)?;
        let opened = Keychain::open(path).map_err(failure_of)?;
        Ok(self.keychain.get_or_init(|| opened))
    }
}

impl KeychainCalls for PinnedKeychain {
    fn keychain_file(&self) -> KeychainFile {
        KeychainFile::of_the_check(self.path.as_deref().map(|path| {
            std::fs::symlink_metadata(path)
                .map(|metadata| metadata.file_type().is_file())
                .map_err(|error| error.kind())
        }))
    }

    fn interaction_allowed(&self) -> Result<bool, CallFailure> {
        (*INTERACTION_OFF.get_or_init(turn_interaction_off)).map_err(failure_of)?;
        interaction_allowed().map_err(failure_of)
    }

    fn own_signature(&self) -> Result<(), CallFailure> {
        pigeon_macos::signature::check_own_signature().map_err(failure_of)
    }

    fn status(&self) -> Result<KeychainStatus, CallFailure> {
        let state = self.keychain()?.state().map_err(failure_of)?;
        Ok(KeychainStatus {
            unlocked: state.is_unlocked(),
            readable: state.is_readable(),
            writable: state.is_writable(),
        })
    }

    fn accounts(
        &self,
        kind: Kind,
        account: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, CallFailure> {
        let limit = u8::try_from(limit)
            .ok()
            .and_then(NonZeroU8::new)
            .ok_or(CallFailure::Malformed)?;
        let search = Search {
            service: kind.service(),
            account,
            limit,
        };
        self.keychain()?.accounts(&search).map_err(failure_of)
    }

    fn read_value(&self, account: &str) -> Result<StoredValue, CallFailure> {
        let taken = self
            .keychain()?
            .read_value(Kind::Item.service(), account, T1Value::LEN)
            .map_err(failure_of)?;
        Ok(match taken {
            LeafValue::Value(value) => StoredValue::Value(value),
            LeafValue::WrongLength(_) => StoredValue::WrongLength,
        })
    }

    fn create(&self, kind: Kind, account: &str, value: &[u8]) -> Result<(), CallFailure> {
        let attributes = ItemAttributes {
            service: kind.service(),
            account,
            label: kind.label(),
        };
        self.keychain()?
            .create(&attributes, value)
            .map_err(failure_of)
    }

    fn delete(&self, kind: Kind, account: &str) -> Result<(), CallFailure> {
        self.keychain()?
            .delete(kind.service(), account)
            .map_err(failure_of)
    }
}

/// The tag of the boot this process runs in (module `boot`).
///
/// # Errors
///
/// `Temporary(AdapterFault)` when the boot session id cannot be read or is not in its canonical
/// form.
pub(super) fn of_this_boot() -> Result<BootTag, FactorSourceError> {
    let bytes = pigeon_macos::boot_session::read_boot_session_id().map_err(|_| ADAPTER_FAULT)?;
    tag_of_boot_session(&bytes).ok_or(ADAPTER_FAULT)
}

/// See [`crate::keystore::FactorSource::available`].
pub(in crate::keystore) fn available() -> Availability {
    driver::available(Bounds::OF_THE_STORE, PinnedKeychain::of_the_effective_user)
}

/// See [`crate::keystore::FactorSource::prepare_locator`].
pub(in crate::keystore) fn prepare_locator() -> Result<PreparedLocator, FactorSourceError> {
    let boot = of_this_boot()?;
    driver::prepare_locator(
        Bounds::OF_THE_STORE,
        PinnedKeychain::of_the_effective_user,
        &boot,
    )
}

/// See [`crate::keystore::FactorSource::create`]: the attempt comes back only when the item
/// was stored.
pub(in crate::keystore) fn create<'lock>(
    attempt: RecordedAttempt<'lock>,
    value: &T1Value,
) -> Result<RecordedAttempt<'lock>, FactorSourceError> {
    driver::create(
        Bounds::OF_THE_STORE,
        PinnedKeychain::of_the_effective_user,
        of_this_boot,
        attempt.locator(),
        value,
    )?;
    Ok(attempt)
}

/// See [`crate::keystore::FactorSource::remove`].
pub(in crate::keystore) fn remove(locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
    driver::remove(
        Bounds::OF_THE_STORE,
        PinnedKeychain::of_the_effective_user,
        of_this_boot,
        locator,
    )
}

/// See [`crate::keystore::FactorSource::raw_output`].
pub(in crate::keystore) fn raw_output(
    locator: &KeyLocator,
    input: HardwareInput<'_>,
    out: &mut RawOutput,
) -> Result<usize, FactorSourceError> {
    driver::raw_output(
        Bounds::OF_THE_STORE,
        PinnedKeychain::of_the_effective_user,
        locator,
        input,
        out,
    )
}

/// See [`crate::keystore::boot_of_t1_name`]: a boot session id that cannot be read is no
/// boot.
pub(in crate::keystore) fn boot_of_t1_name(locator: &KeyLocator) -> NameBoot {
    name_boot(locator.bytes(), of_this_boot().ok().as_ref())
}
