// SPDX-License-Identifier: AGPL-3.0-only
//! A stored contact: the key an account is pinned to and the signed `IdentityDoc` and `DeviceList`
//! the profile last accepted for it (spec section 3.1, ADR 0014 section 2.9, ADR 0011 section 2.6).
//!
//! Four rules keep the version floor across restarts:
//! - Verified on load: [`StoredContact`] is built from stored bytes only by verifying both records
//!   again; the versions come from them, never from the stored numbers.
//! - Every received record goes through `accept_from` (merge list points 6.1 and 6.2): the
//!   `DeviceList` first to `learn_from_stale`, where an equal or lower version teaches its
//!   revocations after both signatures or costs no signature; a forged fork frames nobody.
//! - Pinned from the first record: the first `IdentityDoc` accepted pins the ML-DSA-87 key.
//! - Revocations outlive the list that carried them: the contact keeps a never-shrinking revoked
//!   set (cap [`pigeon_store::contacts::MAX_REVOKED_KEYS`]), and `record::revoked` holds the reload
//!   guard and why reading it back unsigned is trusted.
//! - The listed devices come from the newest bytes, less every key a pinned pair holds back.
//!   Further reasoning: ADR 0011 section 2.8.
//! - The username is a label: the name the account showed when it was added by username. It is
//!   kept from one accepted record to the next, never refreshed and never looked up, and the
//!   contact stays pinned to its account and keys, not to the name.

mod accept;
mod conflict;
mod doc;
mod fold;
mod record;
mod route;

use std::fmt;

use crate::identifiers::{
    AccountId as SdkAccountId, IdentityPqPublicKey as SdkIdentityPqPublicKey,
    VerifiedDeviceList as SdkVerifiedDeviceList, VerifiedIdentityDoc as SdkVerifiedIdentityDoc,
};
use pigeon_crypto::{
    account::AccountId,
    handle::name::HandleName,
    identity_pq::IdentityPqPublicKey,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
};

pub(crate) use self::accept::{Acceptance, Source, accept_from, accept_served_list};
pub(crate) use self::conflict::{IdentityChange, KnownTrust, block_or};
pub(crate) use self::fold::{FoldOutcome, Folded, fold_answers};

/// A contact whose records were verified: public data.
#[derive(Clone)]
pub struct StoredContact {
    account_id: AccountId,
    identity_pq: IdentityPqPublicKey,
    identity_doc: VerifiedIdentityDoc,
    identity_doc_bytes: Vec<u8>,
    device_list: VerifiedDeviceList,
    device_list_bytes: Vec<u8>,
    username: Option<HandleName>,
}

impl fmt::Debug for StoredContact {
    /// The versions only: the keys and the bytes are public but long.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredContact")
            .field("identity_doc_version", &self.identity_doc.version())
            .field("device_list_version", &self.device_list.version())
            .finish_non_exhaustive()
    }
}

impl StoredContact {
    /// The account.
    #[must_use]
    pub(crate) const fn account_id_crypto(&self) -> &AccountId {
        &self.account_id
    }

    /// The ML-DSA-87 identity key the account is pinned to.
    #[must_use]
    pub(crate) const fn identity_pq_crypto(&self) -> &IdentityPqPublicKey {
        &self.identity_pq
    }

    /// The `IdentityDoc` last accepted, verified.
    #[must_use]
    pub(crate) const fn identity_doc_crypto(&self) -> &VerifiedIdentityDoc {
        &self.identity_doc
    }

    /// The `DeviceList` last accepted, verified, with every revocation the
    /// contact holds joined into it.
    #[must_use]
    pub(crate) const fn device_list_crypto(&self) -> &VerifiedDeviceList {
        &self.device_list
    }

    /// The account.
    #[must_use]
    pub fn account_id(&self) -> SdkAccountId {
        SdkAccountId::from_crypto(self.account_id)
    }

    /// The ML-DSA-87 identity key the account is pinned to.
    #[must_use]
    pub fn identity_pq(&self) -> SdkIdentityPqPublicKey {
        SdkIdentityPqPublicKey::from_crypto(self.identity_pq.clone())
    }

    /// The `IdentityDoc` last accepted, verified.
    #[must_use]
    pub fn identity_doc(&self) -> SdkVerifiedIdentityDoc {
        SdkVerifiedIdentityDoc::from_crypto(self.identity_doc.clone())
    }

    /// The `DeviceList` last accepted, verified, with every revocation the
    /// contact holds joined into it.
    #[must_use]
    pub fn device_list(&self) -> SdkVerifiedDeviceList {
        SdkVerifiedDeviceList::from_crypto(self.device_list.clone())
    }

    /// The username the contact was added by, as a canonical name, or `None` for a contact
    /// added any other way. A label the account showed once: it can be out of date, it is
    /// never looked up again and it proves nothing about the account. The bare name is not
    /// unique: another account can carry the same one, so tell contacts apart by account.
    #[must_use]
    pub fn username(&self) -> Option<&str> {
        self.username.as_ref().map(HandleName::as_str)
    }

    /// The username as the canonical name type.
    #[must_use]
    pub(crate) const fn username_crypto(&self) -> Option<&HandleName> {
        self.username.as_ref()
    }

    /// This contact labelled with `username`, the name its account showed in the lookup that
    /// added it; unchanged for `None`, because an add by card shows no name and keeps the held one.
    #[must_use]
    pub(crate) fn labelled(mut self, username: Option<&HandleName>) -> Self {
        if let Some(username) = username {
            self.username = Some(username.clone());
        }
        self
    }

    /// This contact with `username` as its label when that differs from the held one, else
    /// `None`: an add by username of a held contact writes only when the label changes.
    #[must_use]
    pub(crate) fn relabelled_by(&self, username: Option<&HandleName>) -> Option<Self> {
        username
            .filter(|username| self.username.as_ref() != Some(*username))
            .map(|username| self.clone().labelled(Some(username)))
    }

    /// The signed bytes of the `IdentityDoc` last accepted: public data.
    pub(crate) fn identity_doc_bytes(&self) -> &[u8] {
        &self.identity_doc_bytes
    }

    /// The signed bytes of the newest `DeviceList` last accepted: public data.
    pub(crate) fn device_list_bytes(&self) -> &[u8] {
        &self.device_list_bytes
    }
}
