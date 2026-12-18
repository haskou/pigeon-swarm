// SPDX-License-Identifier: AGPL-3.0-only
//! The one source of the T1 store (ADR 0008 section 2.3 rule 5 (a)): the
//! function picks the adapter by `cfg(target_os)` and takes no argument, so no
//! caller can inject a store at runtime. On Linux it is the Secret Service
//! adapter, on macOS the Keychain adapter; every other target gets the absent
//! answer, never a mock.

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use super::absent as adapter;
#[cfg(target_os = "macos")]
use super::keychain as adapter;
use super::seal::Sealed;
#[cfg(target_os = "linux")]
use super::secret_service as adapter;
use super::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NameBoot, NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason,
};
use crate::capability::Presence;

/// The `os-keychain` adapter of this target. Holds no state and no connection;
/// made only by [`os_keychain_source`].
pub struct OsKeychainSource {
    _made_by_the_source_function: (),
}

/// The boot the T1 name `locator` was prepared in, read from the name by the adapter
/// of this target ([`NameBoot`]). Never asks the store. On Linux and macOS the boot
/// field of the name is compared with the boot id (the boot session id on macOS) of
/// this process; every other target answers [`NameBoot::Unknown`] for every name, so
/// no name there counts as one of another boot.
#[must_use]
pub fn boot_of_t1_name(locator: &KeyLocator) -> NameBoot {
    adapter::boot_of_t1_name(locator)
}

/// The T1 store of this target. No I/O: the first store call is in the port
/// methods, each with its own bounded connection or worker (ADR 0008 section 2.7).
#[must_use]
pub const fn os_keychain_source() -> OsKeychainSource {
    OsKeychainSource {
        _made_by_the_source_function: (),
    }
}

impl Sealed for OsKeychainSource {}

impl FactorSource for OsKeychainSource {
    fn kind(&self) -> FactorKind {
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        adapter::available()
    }

    /// A stored value has no user presence (ADR 0008 section 2.9 rule 1), so T1
    /// never reaches the no-password mode.
    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        adapter::prepare_locator()
    }

    /// A T1 store only stores a value: a [`NewKey::Hardware`] is an adapter
    /// fault on every target, and nothing is asked of the store.
    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        match key {
            NewKey::Stored { attempt, value } => {
                adapter::create(attempt, value).map(Created::Stored)
            }
            NewKey::Hardware(_) => Err(FactorSourceError::Temporary(TemporaryReason::AdapterFault)),
        }
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        adapter::remove(locator)
    }

    fn raw_output(
        &self,
        locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        adapter::raw_output(locator, input, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presence_is_not_enforced_and_kind_is_os_keychain() {
        let source = os_keychain_source();
        assert_eq!(source.kind(), FactorKind::OsKeychain);
        assert_eq!(
            source.presence(&KeyLocator::default()),
            Presence::NotEnforced
        );
    }

    #[test]
    fn a_hardware_key_is_an_adapter_fault_and_leaves_the_locator_unset() {
        let mut locator = KeyLocator::default();
        assert_eq!(
            os_keychain_source()
                .create(NewKey::Hardware(&mut locator))
                .err(),
            Some(FactorSourceError::Temporary(TemporaryReason::AdapterFault))
        );
        assert_eq!(locator.bytes(), &[] as &[u8]);
    }

    #[test]
    fn the_source_function_takes_no_store() {
        // Binds the shape: `const fn() -> OsKeychainSource`, no argument, no generic.
        const SOURCE: fn() -> OsKeychainSource = os_keychain_source;
        const _MADE_AT_COMPILE_TIME: OsKeychainSource = os_keychain_source();
        assert_eq!(SOURCE().kind(), FactorKind::OsKeychain);
    }
}
