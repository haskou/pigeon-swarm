// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on the open account and its own person.

use super::{ChatCall, ChatDouble};
use crate::port::chat::{
    CardFault, CardText, ChatEvent, PortFuture, SessionPort, StartFault, StartReport,
};
use crate::port::devices::{DeviceRow, DevicesFault};
use crate::port::profile::{ProfileEntry, ProfileFault, ProfileView};

impl SessionPort for ChatDouble {
    fn start(&self) -> PortFuture<Result<StartReport, StartFault>> {
        self.record(ChatCall::Start);
        let script = self.script.borrow();
        if script.hold_start {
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

    fn lock(&self) -> PortFuture<()> {
        self.record(ChatCall::Lock);
        Box::pin(std::future::ready(()))
    }
}
