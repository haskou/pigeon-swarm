// SPDX-License-Identifier: AGPL-3.0-only
//! The real libp2p connector of the scene with a log (a tap): every request a
//! device puts on the wire is counted for that device, every `Put` is recorded
//! with the answer the node gave, and the version byte of every blob a device
//! sends is kept. It sends everything to the real node; the one thing it may do
//! otherwise is to keep the `Put`s of one device back (`Wire::hold_puts`), so
//! that a message sealed before a revocation reaches the node late. It is a
//! facade over the fault wrapper: the devices share one plan, each connector
//! carries the tag of its device, and each answer below is read from its log.
//!
//! Source of every value: the answer of the node as the connector got it (the
//! tap never invents or maps one), the call log of the plan, the first byte of
//! the blob the product sealed.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

use pigeon_libp2p_client::Libp2pConnector;
use pigeon_proto::mailbox_id::MailboxId;
use pigeon_sdk::error::TransportError;

use super::Party;
use crate::support::faulty::{FaultPlan, Faulty, HeldPut, Op, Rule};

/// The connector of one device: the real one, with the log of the scene.
pub type Tap = Faulty<Libp2pConnector>;

/// Who a connector belongs to: one device of the flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Actor {
    /// The first device of the account A.
    First,
    /// The device that gets revoked.
    Second,
    /// The remaining sibling of the three-device case.
    Third,
    /// The accepted contact B.
    Contact,
}

impl Actor {
    /// Every actor of the scene.
    const ALL: [Self; 4] = [Self::First, Self::Second, Self::Third, Self::Contact];

    /// The tag its connector carries in the plan.
    const fn tag(self) -> u32 {
        self as u32
    }

    /// The account the actor belongs to.
    pub const fn party(self) -> Party {
        match self {
            Self::First | Self::Second | Self::Third => Party::A,
            Self::Contact => Party::B,
        }
    }
}

/// The switches of a [`Wire`].
#[derive(Default)]
struct Controls {
    /// The devices whose `Put`s are kept back.
    holding: BTreeSet<Actor>,
    /// How many calls of each device were logged when its count last started.
    counted_from: BTreeMap<Actor, usize>,
}

/// What every tap of the scene wrote down. Clones share the log.
#[derive(Clone, Default)]
pub struct Wire {
    plan: FaultPlan,
    controls: Arc<Mutex<Controls>>,
}

impl Wire {
    /// The connector of `actor`.
    pub fn tap(&self, actor: Actor) -> Tap {
        Faulty::new(crate::support::connector(), self.plan.clone()).tagged(actor.tag())
    }

    /// How many calls `actor` made in all, since the scene began.
    fn calls_of(&self, actor: Actor) -> usize {
        let tag = actor.tag();
        self.plan
            .log()
            .iter()
            .filter(|call| call.tag == tag)
            .count()
    }

    /// How many requests `actor` put on the wire since the last reset.
    pub fn requests(&self, actor: Actor) -> usize {
        let from = self
            .controls
            .lock()
            .unwrap()
            .counted_from
            .get(&actor)
            .copied()
            .unwrap_or(0);
        self.calls_of(actor) - from
    }

    /// Starts the count of `actor` again.
    pub fn reset_requests(&self, actor: Actor) {
        let calls = self.calls_of(actor);
        self.controls
            .lock()
            .unwrap()
            .counted_from
            .insert(actor, calls);
    }

    /// Gives the plan one rule per device whose `Put`s are kept back.
    fn hold(&self, change: impl FnOnce(&mut BTreeSet<Actor>)) {
        let mut controls = self.controls.lock().unwrap();
        change(&mut controls.holding);
        let rules = controls
            .holding
            .iter()
            .map(|actor| Rule::on(Op::Put).tagged(actor.tag()).holds());
        self.plan.set_rules(rules);
    }

    /// From now on the `Put`s of `actor` are kept back and answered as stored.
    pub fn hold_puts(&self, actor: Actor) {
        self.hold(|holding| {
            holding.insert(actor);
        });
    }

    /// From now on the `Put`s of `actor` go to the node again.
    pub fn release_puts(&self, actor: Actor) {
        self.hold(|holding| {
            holding.remove(&actor);
        });
    }

    /// The `Put`s of `actor` that were kept back, oldest first.
    pub fn held_puts(&self, actor: Actor) -> Vec<HeldPut> {
        let tag = actor.tag();
        self.plan
            .held_puts()
            .into_iter()
            .filter(|held| held.tag == tag)
            .collect()
    }

    /// The answers of the nodes to every `Put` of `actor` into `mailbox`, oldest
    /// first. A `Put` that was kept back has no answer of a node and is not
    /// listed.
    pub fn answers_to_puts(
        &self,
        actor: Actor,
        mailbox: &MailboxId,
    ) -> Vec<Result<(), TransportError>> {
        let tag = actor.tag();
        self.plan
            .log()
            .into_iter()
            .filter(|call| call.op == Some(Op::Put) && call.tag == tag)
            .filter(|call| call.mailbox.as_ref() == Some(mailbox))
            .filter_map(|call| call.outcome)
            .collect()
    }

    /// Every envelope version byte the devices of `party` sent in a blob.
    pub fn versions_sent(&self, party: Party) -> Vec<u8> {
        let tags: Vec<u32> = Actor::ALL
            .into_iter()
            .filter(|actor| actor.party() == party)
            .map(Actor::tag)
            .collect();
        let versions: BTreeSet<u8> = self
            .plan
            .log()
            .iter()
            .filter(|call| tags.contains(&call.tag))
            .filter_map(|call| call.first_byte)
            .collect();
        versions.into_iter().collect()
    }
}
