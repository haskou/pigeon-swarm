// SPDX-License-Identifier: AGPL-3.0-only
//! The next `IdentityDoc` of the own account (ADR 0014 section 2.9; ADR 0011 section 2.6.4).
//!
//! Two copies count: the one this device keeps and the one a node serves, which another device of
//! the account may have signed. Both were signed by the account, so their networks are joined and
//! none is lost. A copy that says all of them already is used as it is: signatures are randomized,
//! so a version is never signed again. Else the next version is signed over the newer copy. Two
//! copies of one version with other bytes are a fork, which only a higher version ends.
//!
//! [`next_doc`] is that one rule, for a device that only learns and for one that signs. Nothing is
//! sent or stored here, and the caller keeps the bytes before it publishes them.

use std::collections::BTreeSet;

use pigeon_crypto::{
    error::RecordError,
    identity_records::{AccountKeys, RecordSigner, identity_doc::VerifiedIdentityDoc},
};
use pigeon_proto::identity_records::NetworkId;

use crate::{account::Account, error::CoreError};

/// An `IdentityDoc` of the own account that verified, with the bytes that verified. Public data.
#[derive(Clone, Debug)]
pub struct VerifiedOwnDoc {
    bytes: Vec<u8>,
    doc: VerifiedIdentityDoc,
}

impl VerifiedOwnDoc {
    /// Verifies `bytes` as a document of the account of `keys`.
    ///
    /// # Errors
    /// The [`RecordError`] of the first check that fails.
    pub fn verify(bytes: Vec<u8>, keys: &AccountKeys) -> Result<Self, RecordError> {
        let pinned = Some(keys.identity_pq_public_key());
        let doc = VerifiedIdentityDoc::verify(&bytes, keys.account_id(), pinned, None)?;
        Ok(Self { bytes, doc })
    }

    /// The bytes as they verified.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.doc.version()
    }

    /// The networks that the document lists.
    #[must_use]
    pub fn networks(&self) -> BTreeSet<&NetworkId> {
        self.doc.network_ids().iter().collect()
    }
}

/// What the account says once two copies of its document are joined.
#[derive(Debug)]
pub enum NextDoc<'a> {
    /// The kept copy says all: it stays.
    Kept,
    /// The served copy is newer and says all: it takes the place of the kept one as it is.
    Served,
    /// No copy says all, or they are a fork: a new version is needed.
    Unsigned(UnsignedDoc<'a>),
}

/// A document that nobody signed yet, one version above the newer copy.
#[derive(Debug)]
pub struct UnsignedDoc<'a> {
    networks: BTreeSet<&'a NetworkId>,
    newer: &'a VerifiedOwnDoc,
}

/// Joins `kept` and `served`, and `joined`, a network that the account enters now.
#[must_use]
pub fn next_doc<'a>(
    kept: &'a VerifiedOwnDoc,
    served: &'a VerifiedOwnDoc,
    joined: Option<&'a NetworkId>,
) -> NextDoc<'a> {
    let served_is_newer = served.doc.version() > kept.doc.version();
    let newer = if served_is_newer { served } else { kept };
    let is_fork = served.doc.version() == kept.doc.version() && served.bytes != kept.bytes;
    let mut networks = kept.networks();
    networks.extend(served.networks());
    networks.extend(joined);
    if is_fork || newer.networks() != networks {
        return NextDoc::Unsigned(UnsignedDoc { networks, newer });
    }
    if served_is_newer {
        NextDoc::Served
    } else {
        NextDoc::Kept
    }
}

impl UnsignedDoc<'_> {
    /// Signs the document as `account`.
    ///
    /// # Errors
    /// [`CoreError::Record`]: `VersionExhausted`, `WrongAccount` for copies of another account, or
    /// an `Encoding` refusal for more networks than a document lists; [`CoreError::Crypto`] when a
    /// key cannot be made.
    pub fn sign(self, account: &Account) -> Result<Vec<u8>, CoreError> {
        let version = self.newer.doc.version().checked_add(1);
        let version = version.ok_or(RecordError::VersionExhausted)?;
        let networks = self.networks.into_iter().cloned().collect();
        let identity = account.identity()?;
        let identity_pq = account.identity_pq()?;
        let signer = RecordSigner::new(&identity, &identity_pq)?;
        Ok(signer.identity_doc(version, networks, Some(&self.newer.doc))?)
    }
}

#[cfg(test)]
mod tests;
