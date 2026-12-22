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
use pigeon_store::own_handles::OwnHandle;

/// The username this device last published in a network, and how findable it is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UsernameStatus {
    /// The last name the account used in the network.
    pub name: HandleName,
    /// How findable it is now: not published (withdrawn), by full handle only, or by name too.
    pub state: PublicationState,
    /// The full username of this account: the name and the suffix of the own account id, written
    /// by `Display` as `name#XXXX-XXXX-XXXX-XXXX`. `None` while the name is not published,
    /// because the text would find nobody. It follows `state`, what this device last asked for,
    /// and not an answer of a node: while `send_pending` is set a node may not hold the entry
    /// yet, and an entry that expired finds nobody.
    pub full_username: Option<FullHandle>,
    /// Unix time in seconds from which the name may be changed: the `published_at` of the entry
    /// that introduced the name plus 24 hours, where a stored time later than the clock plus the
    /// skew counts as 0, as `publish_username` reads it. `None` before an entry of the name was
    /// confirmed.
    pub rename_available_at: Option<u64>,
    /// Unix time in seconds from which the name is renewed: the `published_at` of the oldest
    /// entry a node holds plus `renew_after_days`, read as `renew_username_if_due` reads it. A
    /// time in the past means the renewal is due now. `None` when no entry is held.
    pub renewal_due_at: Option<u64>,
    /// Whether a signed step is kept that the node did not take under every key yet; the next
    /// publication sends it first.
    pub send_pending: bool,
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
        let findable = current.state != PublicationState::NotPublished;
        Some(Self {
            full_username: findable
                .then(|| FullHandle::new(current.name.clone(), HandleSuffix::of(account_id))),
            name: current.name.clone(),
            state: current.state,
            rename_available_at,
            renewal_due_at,
            send_pending: own.pending().is_some(),
        })
    }
}

#[cfg(test)]
mod tests {
    use pigeon_core::handle_publication::{IndexKeys, Published};
    use pigeon_proto::handle_entry::{HandleEntry, HandleKind, HandleNameField, SignedHandleEntry};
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
        let current = Published {
            name: name(),
            state,
        };
        OwnHandle::new(Some(current), published_at, 3, pending)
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

    /// An entry record with zeroed keys and signatures: the store checks its encoding only.
    fn record() -> Vec<u8> {
        SignedHandleEntry {
            fields: HandleEntry {
                kind: HandleKind::Entry,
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
        let step = PendingStep::new(
            HandleKind::Entry,
            IndexKeys {
                full_handle: true,
                name: false,
            },
            record(),
            None,
        )
        .unwrap();

        assert!(
            UsernameStatus::of(&held(Some(1), Some(step)), &account(), None, None)
                .unwrap()
                .send_pending
        );
    }
}
