// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on the open account and its own person.

use super::{ChatCall, ChatDouble, Waits};
use crate::port::chat::{
    CardFault, CardText, ChatEvent, PortFuture, SessionPort, StartFault, StartReport,
};
use crate::port::devices::{DeviceRow, DevicesFault};
use crate::port::first_run::{NodeRefusal, ReachedNode, SavedNode};
use crate::port::profile::{ProfileEntry, ProfileFault, ProfileView};
use crate::port::username::{OwnName, UsernameFault, UsernameWrite, Written};

impl SessionPort for ChatDouble {
    fn start(&self) -> PortFuture<Result<StartReport, StartFault>> {
        self.record(ChatCall::Start);
        let script = self.script.borrow();
        if script.waits == Waits::Start {
            return Box::pin(std::future::pending());
        }
        Box::pin(std::future::ready(script.start.clone()))
    }

    fn next_event(&self) -> PortFuture<Option<ChatEvent>> {
        self.record(ChatCall::NextEvent);
        let mut script = self.script.borrow_mut();
        match script.events.pop_front() {
            Some(event) => Box::pin(std::future::ready(Some(event))),
            None if script.hold => Box::pin(std::future::pending()),
            None => Box::pin(std::future::ready(None)),
        }
    }

    fn own_card(&self) -> PortFuture<Result<CardText, CardFault>> {
        self.record(ChatCall::OwnCard);
        let answer = self.script.borrow().card.clone();
        Box::pin(std::future::ready(answer))
    }

    fn own_devices(&self) -> PortFuture<Result<Vec<DeviceRow>, DevicesFault>> {
        self.record(ChatCall::OwnDevices);
        let answer = self.script.borrow().devices.clone();
        Box::pin(std::future::ready(answer))
    }

    fn kept_node(&self) -> PortFuture<Result<Option<SavedNode>, NodeRefusal>> {
        self.record(ChatCall::KeptNode);
        let answer = self.script.borrow().kept_node.clone();
        Box::pin(std::future::ready(answer))
    }

    fn keep_node(&self, node: &ReachedNode) -> PortFuture<Result<(), NodeRefusal>> {
        self.record(ChatCall::KeepNode(node.clone()));
        let answer = self.script.borrow().keep_node.clone();
        Box::pin(std::future::ready(answer))
    }

    fn own_profile(&self) -> PortFuture<Result<Option<ProfileView>, ProfileFault>> {
        self.record(ChatCall::OwnProfile);
        let answer = self.script.borrow().own_profile.clone();
        Box::pin(std::future::ready(answer))
    }

    fn publish_profile(
        &self,
        entry: &ProfileEntry,
    ) -> PortFuture<Result<ProfileView, ProfileFault>> {
        self.record(ChatCall::PublishProfile(entry.clone()));
        let answer = self.script.borrow().published.clone();
        Box::pin(std::future::ready(answer))
    }

    fn own_username(&self) -> PortFuture<Result<Option<OwnName>, UsernameFault>> {
        self.record(ChatCall::OwnUsername);
        let answer = self.script.borrow().username.clone();
        Box::pin(std::future::ready(answer))
    }

    fn write_username(&self, write: &UsernameWrite) -> PortFuture<Written> {
        self.record(ChatCall::WriteUsername(write.clone()));
        let answer = self.script.borrow().written.clone();
        Box::pin(std::future::ready(answer))
    }

    fn lock(&self) -> PortFuture<()> {
        self.record(ChatCall::Lock);
        if self.script.borrow().waits == Waits::Lock {
            return self.locked.answer();
        }
        Box::pin(std::future::ready(()))
    }
}
