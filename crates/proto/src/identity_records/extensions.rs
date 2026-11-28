// SPDX-License-Identifier: AGPL-3.0-only
//! The capabilities and extensions every identity record carries (spec
//! §3.10.3): their kind-free rules, the registry of known values (empty), the
//! critical rule each record kind applies, and the writer carry-forward.
//!
//! [`RecordExtras`] can only hold values that pass the kind-free rules: ids
//! and types at least 1, strictly ascending, at most [`MAX_CAPABILITIES`] and
//! [`MAX_EXTENSIONS`], at most [`MAX_EXTENSION_BYTES`] of values in all. It
//! accepts a critical extension: whether its type is known depends on the
//! record kind, so `IdentityRecordFields::validate` applies that rule.

use std::fmt;

use super::error::{RecordEncodingError, RecordField};
use super::field_checks::{check_count, check_strictly_ascending};
use super::limits::{MAX_CAPABILITIES, MAX_EXTENSION_BYTES, MAX_EXTENSIONS};

/// The capability ids a reader knows (spec §3.12.2 V23): none yet.
pub(super) const KNOWN_CAPABILITIES: &[u32] = &[];
/// The extension types an `IdentityDoc` reader knows (spec §3.12.2 V23).
pub(super) const KNOWN_IDENTITY_DOC_EXTENSIONS: &[u32] = &[];
/// The extension types a `DeviceList` reader knows (spec §3.12.2 V23).
pub(super) const KNOWN_DEVICE_LIST_EXTENSIONS: &[u32] = &[];
/// The extension types a `Profile` reader knows (spec §3.12.2 V23).
pub(super) const KNOWN_PROFILE_EXTENSIONS: &[u32] = &[];

/// One extension of a record: a type of at least 1, a critical flag and an
/// opaque value of at most [`MAX_EXTENSION_BYTES`], kept byte-exact.
#[derive(Clone, PartialEq, Eq)]
pub struct Extension {
    type_id: u32,
    critical: bool,
    value: Vec<u8>,
}

impl Extension {
    /// An extension from its parts.
    ///
    /// # Errors
    ///
    /// [`RecordEncodingError::ZeroIdentifier`] for type 0;
    /// [`RecordEncodingError::ExtensionBytesTooLong`] for a value over
    /// [`MAX_EXTENSION_BYTES`].
    pub fn new(
        extension_type: u32,
        critical: bool,
        value: Vec<u8>,
    ) -> Result<Self, RecordEncodingError> {
        if extension_type == 0 {
            return Err(RecordEncodingError::ZeroIdentifier {
                field: RecordField::Extensions,
            });
        }
        check_extension_bytes(value.len())?;
        Ok(Self {
            type_id: extension_type,
            critical,
            value,
        })
    }

    /// The extension type.
    #[must_use]
    pub const fn extension_type(&self) -> u32 {
        self.type_id
    }

    /// Whether a reader that does not know the type must refuse the record.
    #[must_use]
    pub const fn is_critical(&self) -> bool {
        self.critical
    }

    /// The opaque value.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// Type, flag and value length: the value is untrusted bytes, kept out of logs.
impl fmt::Debug for Extension {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Extension")
            .field("type", &self.type_id)
            .field("critical", &self.critical)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// The capabilities and extensions of one record, valid under the kind-free
/// rules of spec §3.10.3.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RecordExtras {
    capabilities: Vec<u32>,
    extensions: Vec<Extension>,
}

impl RecordExtras {
    /// No capability and no extension.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            capabilities: Vec::new(),
            extensions: Vec::new(),
        }
    }

    /// Extras from their parts, checked against the kind-free rules.
    ///
    /// # Errors
    ///
    /// The first rule broken, in this order: a count over its cap, a 0
    /// capability, an order that is not strictly ascending, the value total.
    pub fn new(
        capabilities: Vec<u32>,
        extensions: Vec<Extension>,
    ) -> Result<Self, RecordEncodingError> {
        check_count(
            capabilities.len(),
            MAX_CAPABILITIES,
            RecordField::Capabilities,
        )?;
        check_count(extensions.len(), MAX_EXTENSIONS, RecordField::Extensions)?;
        if capabilities.contains(&0) {
            return Err(RecordEncodingError::ZeroIdentifier {
                field: RecordField::Capabilities,
            });
        }
        check_strictly_ascending(&capabilities, RecordField::Capabilities)?;
        let types: Vec<u32> = extensions.iter().map(Extension::extension_type).collect();
        check_strictly_ascending(&types, RecordField::Extensions)?;
        check_extension_bytes(
            extensions
                .iter()
                .map(|extension| extension.value.len())
                .sum(),
        )?;
        Ok(Self {
            capabilities,
            extensions,
        })
    }

    /// The capability ids, strictly ascending.
    #[must_use]
    pub fn capabilities(&self) -> &[u32] {
        &self.capabilities
    }

    /// The extensions, strictly ascending by type.
    #[must_use]
    pub fn extensions(&self) -> &[Extension] {
        &self.extensions
    }

    /// Refuses the first extension marked critical whose type is not in
    /// `known_types`, the registry of one record kind.
    pub(super) fn check_critical_known(
        &self,
        known_types: &[u32],
    ) -> Result<(), RecordEncodingError> {
        match self
            .extensions
            .iter()
            .find(|extension| extension.critical && !known_types.contains(&extension.type_id))
        {
            Some(unknown) => Err(RecordEncodingError::UnknownCriticalExtension(
                unknown.type_id,
            )),
            None => Ok(()),
        }
    }

    /// The writer carry-forward of spec §3.10.3: every unknown capability and
    /// every unknown non-critical extension of `self`, byte-exact. A subset of
    /// valid extras keeps their order and stays under their caps.
    pub(super) fn carried_forward(&self, known_types: &[u32]) -> Self {
        Self {
            capabilities: self
                .capabilities
                .iter()
                .copied()
                .filter(|id| !KNOWN_CAPABILITIES.contains(id))
                .collect(),
            extensions: self
                .extensions
                .iter()
                .filter(|extension| {
                    !extension.critical && !known_types.contains(&extension.type_id)
                })
                .cloned()
                .collect(),
        }
    }
}

/// Counts, ids, types, flags and value lengths; never a value byte.
impl fmt::Debug for RecordExtras {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordExtras")
            .field("capabilities", &self.capabilities)
            .field("extensions", &self.extensions)
            .finish()
    }
}

fn check_extension_bytes(len: usize) -> Result<(), RecordEncodingError> {
    if len > MAX_EXTENSION_BYTES {
        return Err(RecordEncodingError::ExtensionBytesTooLong {
            len,
            max: MAX_EXTENSION_BYTES,
        });
    }
    Ok(())
}

#[cfg(test)]
#[path = "extensions_tests.rs"]
mod extensions_tests;
