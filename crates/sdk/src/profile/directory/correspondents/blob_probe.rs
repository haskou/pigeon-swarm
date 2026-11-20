// SPDX-License-Identifier: AGPL-3.0-only
//! A probe for the tests of the new-device fan-out: it opens a session-starting
//! message with the real private prekeys of the profile, on a **copy** of the
//! sessions table, and returns what the core inbox read, before the receive
//! grant gate (`gate.rs`) has judged the grant. The profile itself changes
//! nothing: its sessions, contacts and prekeys are untouched, so the same blob
//! can then go through the real receive path.
//!
//! The steps are the ones of `first_message::open_first_message` that the core
//! needs (open, verify the attached records, bind, commit), with real keys and
//! real signed records; only the sessions table is a throwaway database.

use std::sync::Arc;

use pigeon_core::{
    account::Account,
    inbox::{Inbox, OpenOutcome, ReceivingDevice},
};
use pigeon_crypto::{
    clock::Clock,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
    local_protection::database_key::create_database_key,
    session::{peer::SessionPeer, stored::StoredSessions},
};
use pigeon_store::{
    error::StoreError,
    seen_base_keys::SeenBaseKeyTable,
    sessions::{SessionRows, SessionTable},
};

use super::Profile;
use crate::test_files::create_database;

impl Profile {
    /// What the core inbox reads from the session-starting `blob` for `account`
    /// (the account of this profile), with the provenance of the record it
    /// would be opened on.
    pub(crate) fn open_first_message_on_a_copy(
        &self,
        account: &Account,
        blob: &[u8],
        clock: &Arc<dyn Clock>,
    ) -> OpenOutcome {
        let directory = tempfile::tempdir().unwrap();
        let (key, _) = create_database_key(&self.root_key).unwrap();
        let copy = create_database(&directory.path().join("copy.db"), &key).unwrap();
        let identity = account.identity().unwrap();
        let own_keys = account.keys().unwrap();
        let table = SessionTable::new(&copy);
        let held = StoredSessions::new(
            &identity,
            own_keys,
            self.device_id,
            self.device.registration_id(),
            &table,
            Arc::clone(clock),
        );
        let seen = SeenBaseKeyTable::new(&copy);
        let inbox =
            Inbox::with_prekeys(self.load_held_private_prekeys().unwrap(), Arc::clone(clock));
        let receiver = ReceivingDevice::new(
            &identity,
            own_keys,
            self.device.auth_key().public_key().unwrap(),
        );
        let pending = inbox
            .begin_first_message(&receiver, blob, None, &held, &seen)
            .unwrap();
        let claimed = *pending.claimed_sender();
        let doc =
            VerifiedIdentityDoc::verify(pending.identity_doc(), &claimed.account_id, None, None)
                .unwrap();
        let list = VerifiedDeviceList::verify(pending.device_list(), doc.keys(), None).unwrap();
        let remote = list.active_device(claimed.device_id).unwrap();
        let peer = SessionPeer::new(doc.keys(), &remote).unwrap();
        let bound = pending.bind(&peer).unwrap();
        let mut outcome = None;
        copy.transaction::<_, StoreError>(|transaction| {
            outcome = Some(
                bound
                    .commit(&mut SessionRows::new(transaction))
                    .map_err(|_| StoreError::WrongDatabaseKey)?,
            );
            Ok(())
        })
        .unwrap();
        outcome.expect("the commit ran")
    }
}
