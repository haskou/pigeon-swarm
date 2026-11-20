// SPDX-License-Identifier: AGPL-3.0-only
//! The revocation and the rotation of the flow: the existing device revokes the
//! second behind the password gate, the clock of the profiles moves, and every
//! device runs what is due at that time through the product (`own_list` check,
//! `run_due_rotations`, the reads of the inbox). Nothing here shortens a deadline
//! or hands a key from one device to another: the clock is the manual clock of
//! the profile environment (shortcut (b) of the head of `f07_revoke_device.rs`).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]
#![allow(
    clippy::large_futures,
    reason = "the rotation and the inbox futures hold a libp2p connection and the sessions; the test awaits them once, on its own stack"
)]

use std::{sync::Arc, time::Duration};

use pigeon_platform::clock::{ManualClock, SystemClock};
use pigeon_sdk::{
    Messenger, NodeRoles, Profile,
    error::SdkError,
    messenger::{RotationGrantDelivery, RoundOutcome, RoundReport},
    own_recheck::{UniformDraw, check_own_device_list},
};

use super::{
    Device,
    world::{
        ACCOUNT_NODE, BUNDLE_NODE, Member, PASSWORD_FIRST, World, account_roles, contact_roles,
        copy_profile, directory_of, environment_of, network, replicate_records, unix_secs,
    },
};

/// The longest a deadline can be (spec section 4.5.7: 48 h), with a margin for
/// the probe to tell a missing round from a late one.
const PROBE_LIMIT: Duration = Duration::from_hours(60);
/// The reads of one inbox that make a drain: far more than the messages of the
/// flow.
const DRAIN_LIMIT: usize = 20;

/// The draw of the node a check reads from: there is one node to read from.
struct OnlyNode;

impl UniformDraw for OnlyNode {
    fn below(&self, _bound: u64) -> u64 {
        0
    }
}

impl World {
    /// The existing device revokes the second behind the password gate; the list
    /// goes to the first node, the other nodes get a copy, and the remaining
    /// sibling checks its own list once, as its re-check timer would.
    pub async fn revoke_second(&mut self) {
        let authorization = self
            .first
            .profile
            .authorize(PASSWORD_FIRST.as_bytes())
            .unwrap();
        let key = self
            .second
            .profile
            .device()
            .auth_key()
            .public_key()
            .unwrap();
        let mut directory = directory_of(self.node(BUNDLE_NODE)).await;
        self.first
            .profile
            .publish_device_revocation(authorization, &mut directory, &key)
            .await
            .expect("the revocation is published");
        replicate_records(&self.first, self.node(BUNDLE_NODE), &self.addresses[1..]).await;
        if let Some(third) = &self.third {
            self.observe(third).await;
        }
        self.revoked_at = Some(unix_secs(&self.clock));
        self.offset = Duration::ZERO;
    }

    /// One check of the own `DeviceList` of `member` at the node that holds its
    /// mailbox: the product's re-check step (ADR 0027 section 2.2).
    async fn observe(&self, member: &Member) {
        let records = member
            .profile
            .published_records(&member.account_id)
            .unwrap()
            .unwrap();
        check_own_device_list(
            &member.profile,
            &self.wire.tap(member.actor),
            &OnlyNode,
            &[self.node(ACCOUNT_NODE).to_owned()],
            (&member.account_id, records.identity_doc().keys()),
        )
        .await
        .expect("the own list check");
    }

    /// The rotation rounds of `member` that are due now, run to the end through
    /// the product. A removed device runs nothing (rows W11 and D16).
    async fn run_rotation(&self, member: &Member) {
        let messenger = Messenger::new(
            self.wire.tap(member.actor),
            &member.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let roles = account_roles(&self.addresses);
        let queue = RotationGrantDelivery::new(&messenger, &roles);
        match messenger
            .run_due_rotations(&network(), &roles, &queue)
            .await
        {
            Ok(report) => {
                let outcomes: Vec<RoundOutcome> =
                    report.rounds().iter().map(RoundReport::outcome).collect();
                assert!(
                    outcomes
                        .iter()
                        .all(|outcome| *outcome == RoundOutcome::Completed),
                    "{:?} left a round open: {outcomes:?}",
                    member.actor
                );
            }
            Err(SdkError::OwnDeviceRemoved) => {}
            Err(error) => panic!("the rotation of {:?} failed: {error}", member.actor),
        }
    }

    /// Reads the inbox of `member` at `roles` until it holds nothing more: the
    /// grant-only messages and the sibling grants the rotation sent are opened
    /// and kept by the product.
    async fn drain(&self, member: &Member, roles: &NodeRoles) {
        let messenger = Messenger::new(
            self.wire.tap(member.actor),
            &member.profile,
            Arc::new(SystemClock),
        )
        .unwrap();
        let mut inbox = messenger.publish_inbox(&network(), roles).await.unwrap();
        for _ in 0..DRAIN_LIMIT {
            match inbox.poll().await {
                Ok(Some(_)) => {}
                Ok(None) => return,
                Err(error) => panic!("the inbox of {:?} failed: {error}", member.actor),
            }
        }
        panic!("the inbox of {:?} never ran dry", member.actor);
    }

    /// The devices in the order the clock reaches them: the remaining ones, then
    /// the removed one.
    fn in_order(&self) -> Vec<&Member> {
        let mut order = vec![&self.first];
        order.extend(self.third.as_ref());
        order.push(&self.second);
        order
    }

    /// Moves the clock to `since` after the revocation and lets every device run
    /// what is due: its own list check (the removed device learns it was removed
    /// here) and its rotation.
    pub async fn advance_to(&mut self, since: Duration) {
        match since.checked_sub(self.offset) {
            Some(forward) => self.clock.advance(forward),
            None => self.clock.set_back(self.offset.saturating_sub(since)),
        }
        self.offset = since;
        for member in self.in_order() {
            self.observe(member).await;
            self.run_rotation(member).await;
        }
    }

    /// Moves the clock one second past the deadline of every remaining device, lets
    /// each run its due rotation, and then lets the contact and the remaining
    /// devices read what the rotation sent.
    pub async fn pass_deadline(&mut self) {
        let latest = self
            .remaining()
            .into_iter()
            .map(|device| self.deadline_of(device))
            .max()
            .expect("a remaining device");
        self.advance_to(latest + Duration::from_secs(1)).await;
        self.drain(&self.contact, &contact_roles(&self.addresses))
            .await;
        for device in self.remaining() {
            self.drain(self.member(device), &account_roles(&self.addresses))
                .await;
        }
    }

    /// The deadline, counted from the revocation, that the product drew for the
    /// rotation of `of`. The profile keeps its mark in its store and offers no
    /// accessor of the deadline, and asking the profile itself would seal the
    /// round it holds due, so it is found by what the product does with a copy:
    /// copies of the profile are opened with a clock that stands `t` seconds past
    /// the revocation, and the smallest `t` at which `due_rotation_rounds` holds
    /// a round is the deadline.
    pub fn deadline_of(&self, of: Device) -> Duration {
        let member = self.member(of);
        if let Some(found) = self.deadlines.lock().unwrap().get(&member.actor) {
            return *found;
        }
        let base = self.revoked_at.expect("the revocation has been published");
        let due_at = |offset: u64| -> bool {
            let folder = tempfile::tempdir_in(self.probes.path()).unwrap();
            let path = copy_profile(&member.path, folder.path());
            let clock = ManualClock::at_unix_secs(base + offset);
            let profile = Profile::open_existing_in(
                &path,
                member.password.as_bytes(),
                &environment_of(&clock),
            )
            .unwrap();
            let due = !profile.due_rotation_rounds().unwrap().is_empty();
            drop(profile);
            due
        };
        let (mut low, mut high) = (0_u64, PROBE_LIMIT.as_secs());
        assert!(!due_at(low), "{of:?} has a round due at the revocation");
        assert!(due_at(high), "{of:?} drew no round within the probe limit");
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            if due_at(middle) {
                high = middle;
            } else {
                low = middle;
            }
        }
        let deadline = Duration::from_secs(high);
        self.deadlines
            .lock()
            .unwrap()
            .insert(member.actor, deadline);
        deadline
    }
}
