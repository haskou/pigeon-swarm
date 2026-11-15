// SPDX-License-Identifier: AGPL-3.0-only
//! A stored contact: the key an account is pinned to and the signed
//! `IdentityDoc` and `DeviceList` the profile last accepted for it (spec
//! section 3.1, ADR 0014 section 2.9, PS-446).
//!
//! Four rules keep the version floor of a contact across restarts:
//!
//! - **Verified on load.** What the store returns is bytes. [`StoredContact`]
//!   is built from them only by verifying both records again, the
//!   `IdentityDoc` against the account and the pinned key, the `DeviceList`
//!   under the keys of that `IdentityDoc`. The versions come from the verified
//!   records, never from the stored numbers; a stored number that disagrees
//!   means the record was edited.
//! - **Every received record goes through one function**, `accept_from` (the
//!   private modules `accept`, `doc`, `route` and `fold` hold the rules; ADR 0011
//!   section 2.6, merge list, points 6.1 and 6.2). The `DeviceList` goes first
//!   to the stale step, `VerifiedDeviceList::learn_from_stale`: a version above
//!   the held one is verified and joined as `VerifiedDeviceList::verify` does; a
//!   version equal to or below it teaches its revocations after both signatures,
//!   or teaches nothing and costs **no signature at all** (the same bytes again,
//!   a lower list, another list for the held version). The `IdentityDoc` is
//!   compared with the held bytes before any signature and verified by
//!   `peer::verify_identity_doc` otherwise; a refused one does not stop the list
//!   of its answer, which is checked under the keys of the held document.
//!   Another list signed for the held version is an equivocation only when it
//!   taught a revocation (both signatures checked): a forged fork frames
//!   nobody. What was learned is stored first and the refusal is returned after.
//! - **Pinned from the first record.** The first `IdentityDoc` accepted for an
//!   account pins its ML-DSA-87 key; every later one must carry the same key.
//! - **Revocations outlive the list that carried them** (PS-449, PS-464). A
//!   newest list may omit a revocation an older one published (ADR 0011
//!   section 2.6, merge list, points 4 and 6), and the joined list holds it only in
//!   memory. So the contact keeps the newest signed `DeviceList` **and a
//!   never-shrinking set of revoked `(device id, device key)` entries** learned
//!   from it and from older or forked lists (user decision 2026-10-24). After
//!   each acceptance the set is the full revoked set of the joined list, so it
//!   is always a superset of the set before; the store refuses a replacement
//!   that drops a key and a set over its cap
//!   ([`pigeon_store::contacts::MAX_REVOKED_KEYS`], equal to the tombstone cap
//!   of ADR 0011) is refused whole. Loading verifies the newest list and then
//!   applies the stored set as tombstones; the private module `revoked` says who
//!   writes the set and why reading it back without a signature is trusted.
//!   A contact written by PS-449 (format 2: older signed lists) is migrated on
//!   its first load: the lists are verified, their revocations written as the
//!   set, the lists dropped. The joined list is in memory only, and a rebuild
//!   from the newest bytes and the revoked set alone can make active a key the
//!   join had refused at the entry cap, a standby key, or a key listed under
//!   another id (ADR 0011 section 2.6, merge list, point 5). Exactly when the
//!   plain rebuild fails or differs from the rebuild with the pairs (a standby
//!   key alone makes them differ), the record also holds the **allowed pairs**
//!   (the active keys the newest bytes list under the same id) and the
//!   **pinned pairs** (every other live key, which counts for the cap and is
//!   unusable until a newer list lists it again at or below its id): store
//!   format 4. The record is written only if
//!   the list rebuilt from it admits no more than the joined list, and is read
//!   back only as a rebuild from it.
//!
//! The listed (active) devices come from the newest bytes, less every key a
//! pinned pair holds back.

mod accept;
mod conflict;
mod doc;
mod fold;
mod record;
mod revoked;
mod route;

use std::fmt;

use pigeon_crypto::{
    account::AccountId,
    identity_pq::IdentityPqPublicKey,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
};

pub(crate) use self::accept::{Acceptance, Source, accept_from, accept_served_list};
pub(crate) use self::conflict::{IdentityChange, KnownTrust, SendGate};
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
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The ML-DSA-87 identity key the account is pinned to.
    #[must_use]
    pub const fn identity_pq(&self) -> &IdentityPqPublicKey {
        &self.identity_pq
    }

    /// The `IdentityDoc` last accepted, verified.
    #[must_use]
    pub const fn identity_doc(&self) -> &VerifiedIdentityDoc {
        &self.identity_doc
    }

    /// The `DeviceList` last accepted, verified, with every revocation the
    /// contact holds joined into it.
    #[must_use]
    pub const fn device_list(&self) -> &VerifiedDeviceList {
        &self.device_list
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
