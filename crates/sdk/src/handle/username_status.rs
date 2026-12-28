// SPDX-License-Identifier: AGPL-3.0-only
//! What the handle says of the username of this device in one network: a view of the record the
//! store keeps (spec 3.6.4 and 3.6.5), with the time from which a rename is allowed. Public data:
//! a username is public, and the view holds no key or signed byte. It holds the full username,
//! the name joined with the suffix of the own account id (the first 10 bytes of it, which every
//! full handle shows), and no other part of the account.

use pigeon_core::full_handle::FullHandle;
use pigeon_core::handle_publication::PublicationState;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::handle::{index_key::HandleSuffix, name::HandleName};
use pigeon_store::own_handles::{OwnHandle, StepRole};

/// The username this device last published in a network, and how people may find it: what a node
/// may hold, never only what the person asked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UsernameStatus {
    /// The last name the account used in the network.
    pub name: HandleName,
    /// How people may find it now. A name is not published only once a node holds no entry of it:
    /// while a withdrawal is kept ([`UsernameStatus::send_pending`]) the state is still the one
    /// that a node may show.
    pub state: PublicationState,
    /// The full username of this account: the name and the suffix of the own account id, written
    /// by `Display` as `name#XXXX-XXXX-XXXX-XXXX`. `None` when no node may hold the entry under
    /// the full handle, because the text would find nobody: the name is not published, or it is
    /// held under the bare name alone. While `send_pending` is set a node may not hold the entry
    /// yet, and an entry that expired finds nobody.
    pub full_username: Option<FullHandle>,
    /// Unix time in seconds from which the name may be changed: the `published_at` of the entry
    /// that introduced the name plus 24 hours, where a stored time later than the clock plus the
    /// skew counts as 0, as `publish_username` reads it. `None` when no time of the name is kept:
    /// every key refused the entry that introduced it. An entry whose answer was lost has a time.
    pub rename_available_at: Option<u64>,
    /// Unix time in seconds from which the name is renewed: the `published_at` of the oldest
    /// entry a node holds plus `renew_after_days`, read as `renew_username_if_due` reads it. A
    /// time in the past means the renewal is due now. `None` when no renewal takes the name: it is
    /// not published, being withdrawn, held under the bare name alone, or published by another
    /// device of the account since.
    pub renewal_due_at: Option<u64>,
    /// Whether a signed step is kept that the node did not take under every key yet; the next
    /// publication sends it first.
    pub send_pending: bool,
    /// Whether that kept step renews the name; `false` when no step is kept.
    pub pending_renewal: bool,
}

impl UsernameStatus {
    /// The view of the record `own` of the account `account_id`, or `None` before the first
    /// publication. `rename_available_at` is what `Profile::rename_available_at` gives for `own`
    /// and `renewal_due_at` what `Profile::renewal_due_at` gives: the one reading of each time.
    #[must_use]
    pub(crate) fn of(
        own: &OwnHandle,
        account_id: &AccountId,
        rename_available_at: Option<u64>,
        renewal_due_at: Option<u64>,
    ) -> Option<Self> {
        let current = own.current()?;
        let name = current.name();
        Some(Self {
            full_username: current
                .held()
                .full_handle
                .then(|| FullHandle::new(name.clone(), HandleSuffix::of(account_id))),
            name: name.clone(),
            state: current.found(),
            rename_available_at,
            renewal_due_at,
            send_pending: own.pending().is_some(),
            pending_renewal: own
                .pending()
                .is_some_and(|step| step.role() == StepRole::Renewal),
        })
    }

    /// Whether the text `typed` names this username, read as every call that takes a typed name
    /// reads it: other letter case and wide letters name it too. Text that is no username names
    /// none.
    #[must_use]
    pub fn names(&self, typed: &str) -> bool {
        HandleName::normalize(typed).is_ok_and(|name| name == self.name)
    }
}

#[cfg(test)]
mod tests {
    use pigeon_core::handle_publication::{HeldName, IndexKeys};
    use pigeon_proto::handle_entry::{
        HandleEntry, HandleIndexKind, HandleKind, HandleNameField, SignedHandleEntry,
    };
    use pigeon_proto::identity_records::{
        ACCOUNT_ID_BYTES, CLASSICAL_SIGNATURE_BYTES, IDENTITY_PQ_PUBLIC_KEY_BYTES,
        IDENTITY_PUBLIC_KEY_BYTES, NetworkId, POST_QUANTUM_SIGNATURE_BYTES, RecordSignature,
    };
    use pigeon_store::own_handles::PendingStep;

    use super::*;

    fn name() -> HandleName {
        HandleName::from_canonical(b"alice").unwrap()
    }

    fn account() -> AccountId {
        *pigeon_crypto::mothers::account_keys_a()
            .unwrap()
            .account_id()
    }

    fn held(published_at: Option<u64>, pending: Option<PendingStep>) -> OwnHandle {
        held_in(PublicationState::FullHandleOnly, published_at, pending)
    }

    fn held_in(
        state: PublicationState,
        published_at: Option<u64>,
        pending: Option<PendingStep>,
    ) -> OwnHandle {
        let current = HeldName::new(name(), state, state.keys());
        OwnHandle::new(current, published_at, 3, pending)
    }

    #[test]
    fn the_full_username_is_the_name_and_the_suffix_of_the_account_in_each_published_state() {
        for state in [
            PublicationState::FullHandleOnly,
            PublicationState::FindableByName,
        ] {
            let status =
                UsernameStatus::of(&held_in(state, Some(1), None), &account(), None, None).unwrap();

            let full = status
                .full_username
                .expect("a published name finds the account");
            assert_eq!(full.name(), &name());
            assert_eq!(full.suffix(), &HandleSuffix::of(&account()));
            assert_eq!(FullHandle::parse(&full.to_string()), Ok(full));
        }
    }

    #[test]
    fn a_name_that_is_not_published_has_no_full_username() {
        let status = UsernameStatus::of(
            &held_in(PublicationState::NotPublished, Some(1), None),
            &account(),
            None,
            None,
        )
        .unwrap();

        assert_eq!(status.name, name());
        assert_eq!(status.full_username, None);
    }

    #[test]
    fn a_record_with_no_name_has_no_status() {
        assert_eq!(
            UsernameStatus::of(&OwnHandle::new(None, None, 0, None), &account(), None, None),
            None
        );
    }

    #[test]
    fn the_view_carries_the_name_the_state_and_the_rename_time_it_is_given() {
        let status = UsernameStatus::of(
            &held(Some(1_000), None),
            &account(),
            Some(1_000 + 86_400),
            Some(5_000),
        )
        .unwrap();

        assert_eq!(status.rename_available_at, Some(1_000 + 86_400));
        assert_eq!(status.renewal_due_at, Some(5_000));
        assert_eq!(
            (status.name, status.state, status.send_pending),
            (name(), PublicationState::FullHandleOnly, false)
        );
        assert_eq!(
            UsernameStatus::of(&held(None, None), &account(), None, None)
                .unwrap()
                .rename_available_at,
            None
        );
    }

    /// An entry for the full-handle key with zeroed keys and signatures: the store checks its encoding only.
    fn record() -> Vec<u8> {
        SignedHandleEntry {
            fields: HandleEntry {
                kind: HandleKind::Entry,
                index: HandleIndexKind::FullHandle,
                name: HandleNameField::new(b"alice".to_vec()).unwrap(),
                account_id: [0; ACCOUNT_ID_BYTES],
                identity_public_key: [0; IDENTITY_PUBLIC_KEY_BYTES],
                identity_pq_public_key: Box::new([0; IDENTITY_PQ_PUBLIC_KEY_BYTES]),
                network_id: NetworkId::new(b"net".to_vec()).unwrap(),
                version: 1,
                published_at: 1_000,
            },
            signature: RecordSignature::new(
                [0; CLASSICAL_SIGNATURE_BYTES],
                Box::new([0; POST_QUANTUM_SIGNATURE_BYTES]),
            ),
        }
        .encode()
    }

    #[test]
    fn a_kept_step_shows_as_pending() {
        let step = PendingStep::new(vec![record()], StepRole::Plain).unwrap();

        assert!(
            UsernameStatus::of(&held(Some(1), Some(step)), &account(), None, None)
                .unwrap()
                .send_pending
        );
    }

    #[test]
    fn the_status_of_each_row_tells_what_a_node_may_hold() {
        use PublicationState::{FindableByName, FullHandleOnly, NotPublished};
        let keys = |full_handle, name| IndexKeys { full_handle, name };
        for (choice, held, found) in [
            (NotPublished, keys(false, false), NotPublished),
            (FullHandleOnly, keys(true, false), FullHandleOnly),
            (FindableByName, keys(true, true), FindableByName),
            (FindableByName, keys(false, true), FindableByName),
            (NotPublished, keys(true, false), FullHandleOnly),
            (NotPublished, keys(false, true), FindableByName),
            (NotPublished, keys(true, true), FindableByName),
            (FullHandleOnly, keys(true, true), FindableByName),
        ] {
            let row = HeldName::new(name(), choice, held).expect("one of the eight rows");
            let own = OwnHandle::new(Some(row), Some(1), 3, None);
            let status = UsernameStatus::of(&own, &account(), None, None).unwrap();
            assert_eq!(status.state, found, "{choice:?} {held:?}");
            assert_eq!(
                status.full_username.is_some(),
                held.full_handle,
                "{choice:?} {held:?}"
            );
        }
    }

    #[test]
    fn a_typed_name_is_compared_as_the_library_reads_it() {
        let status = UsernameStatus::of(&held(Some(1), None), &account(), None, None).unwrap();
        for (typed, named) in [
            ("alice", true),
            ("ALICE", true),
            ("\u{ff41}\u{ff4c}\u{ff49}\u{ff43}\u{ff45}", true),
            (" alice", false),
            ("alicia", false),
            ("", false),
        ] {
            assert_eq!(status.names(typed), named, "{typed:?}");
        }
    }

    #[test]
    fn a_kept_renewal_is_told_apart() {
        let entry = |role| PendingStep::new(vec![record()], role).unwrap();
        for (kept, pending, renewal) in [
            (None, false, false),
            (Some(entry(StepRole::Plain)), true, false),
            (Some(entry(StepRole::Renewal)), true, true),
            (Some(entry(StepRole::FirstName)), true, false),
            (Some(entry(StepRole::Rename)), true, false),
        ] {
            let status = UsernameStatus::of(&held(Some(1), kept), &account(), None, None).unwrap();
            assert_eq!(
                (status.send_pending, status.pending_renewal),
                (pending, renewal)
            );
        }
    }
}
