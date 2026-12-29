// SPDX-License-Identifier: AGPL-3.0-only
//! The source of the kind `macos-se-hybrid` (ADR 0008 sections 2.7 and 2.8): a
//! P-256 key and an ML-KEM-1024 key in the Secure Enclave of a Mac, asked
//! through the leaf `pigeon-macos` (ADR 0004 section 15).
//!
//! Nothing here derives or encapsulates. A key exists only as its two key files
//! in the locator, so no store holds an item: a removal asks nothing, and no
//! name of a key is ever recorded. Every key is made without a presence policy,
//! and nothing shows a policy of a stored key, so the presence of this source is
//! [`Presence::NotEnforced`], whatever a locator holds.
//!
//! The pure part ([`operations`]) compiles under `cfg(any(test, target_os =
//! "macos"))`, so the Linux tests run it. Every target but macOS answers that
//! there is no chip.

#[cfg(target_os = "macos")]
mod calls;
#[cfg(test)]
mod mac_tests;
#[cfg(any(test, target_os = "macos"))]
mod operations;

#[cfg(target_os = "macos")]
use self::calls as adapter;
#[cfg(not(target_os = "macos"))]
use self::no_chip as adapter;
use super::hybrid::{
    HALF_LEN, HalvesWritten, HybridKey, HybridLocator, PEER_POINT_LEN, has_the_form,
};
use super::seal::Sealed;
use super::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason,
};
use crate::capability::Presence;
use pigeon_key_protection_charter::KeyProtectionCharter;

const WRONG_ADAPTER: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::WrongAdapter);
const ADAPTER_FAULT: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::AdapterFault);

/// The security chip of this Mac. Holds no state; made only by
/// [`security_chip_source`].
pub struct SecurityChipSource {
    _made_by_the_source_function: (),
}

/// The security chip of this target. No I/O: the chip is asked by the port
/// methods, each within one bounded operation.
#[must_use]
pub const fn security_chip_source(_charter: &KeyProtectionCharter) -> SecurityChipSource {
    security_chip_source_ungated()
}

/// [`security_chip_source`] without the charter, for the unit tests of this
/// crate, which take no dependency edge that could make one.
const fn security_chip_source_ungated() -> SecurityChipSource {
    SecurityChipSource {
        _made_by_the_source_function: (),
    }
}

impl Sealed for SecurityChipSource {}

impl FactorSource for SecurityChipSource {
    fn kind(&self) -> FactorKind {
        FactorKind::MacosSeHybrid
    }

    fn available(&self) -> Availability {
        adapter::available()
    }

    /// Never asks the chip and never reads the locator: any program of the user
    /// can edit that file (ADR 0008 section 2.9 rule 1).
    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Err(WRONG_ADAPTER)
    }

    /// The call of the kinds with one result; this kind has
    /// [`Self::create_hybrid`].
    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        Err(WRONG_ADAPTER)
    }

    /// No store holds the key, so its end is the end of the locator file, which
    /// the caller deletes. A damaged payload of the right form is as gone as a
    /// sound one, so its check is not looked at.
    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        if has_the_form(locator) {
            Ok(Removal::AbsentFinal)
        } else {
            Err(ADAPTER_FAULT)
        }
    }

    /// The call of the kinds with one result; this kind has
    /// [`Self::hybrid_raw_output`].
    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        Err(WRONG_ADAPTER)
    }

    fn create_hybrid(&self) -> Result<HybridKey, FactorSourceError> {
        adapter::create()
    }

    fn hybrid_raw_output(
        &self,
        locator: &HybridLocator<'_>,
        peer: &[u8; PEER_POINT_LEN],
        out: &mut RawOutput,
    ) -> Result<HalvesWritten, FactorSourceError> {
        if out.len() != 2 * HALF_LEN {
            return Err(ADAPTER_FAULT);
        }
        adapter::derive(locator, peer, out)
    }
}

/// The answers of a target without this chip: the store is absent and every
/// other call is refused as a wrong build (ADR 0008 section 2.7 rule 4).
#[cfg(not(target_os = "macos"))]
mod no_chip {
    use super::{
        Availability, FactorSourceError, HalvesWritten, HybridKey, HybridLocator, PEER_POINT_LEN,
        RawOutput, WRONG_ADAPTER,
    };

    pub(super) const fn available() -> Availability {
        Availability::Absent
    }

    pub(super) const fn create() -> Result<HybridKey, FactorSourceError> {
        Err(WRONG_ADAPTER)
    }

    pub(super) const fn derive(
        _locator: &HybridLocator<'_>,
        _peer: &[u8; PEER_POINT_LEN],
        _out: &mut RawOutput,
    ) -> Result<HalvesWritten, FactorSourceError> {
        Err(WRONG_ADAPTER)
    }
}

#[cfg(test)]
mod tests;
