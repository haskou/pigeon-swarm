// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on the contacts.

use super::{ChatCall, ChatDouble};
use crate::port::chat::{
    AccountKey, AddFault, Added, AliasFault, CardFound, ChatPage, ContactPage, ContactsCursor,
    ContactsPort, DeleteFault, FindFault, Found, ListFault, LocalNameText, NumberFault, PasteFault,
    PastedCard, PortFuture, SafetyNumber, SearchText, Trust, TypedNumber,
};
use crate::port::profile::{ProfileFault, ProfileView};

impl ContactsPort for ChatDouble {
    fn contacts(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ContactPage, ListFault>> {
        self.record(ChatCall::Contacts(after, at_least));
        let answer = self.script.borrow().contacts.clone();
        Box::pin(std::future::ready(answer))
    }

    fn chats(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ChatPage, ListFault>> {
        self.record(ChatCall::Chats(after, at_least));
        let answer = self.script.borrow().chats.clone();
        Box::pin(std::future::ready(answer))
    }

    fn search(&self, typed: &SearchText) -> PortFuture<Result<Vec<Found>, FindFault>> {
        self.record(ChatCall::Search(typed.clone()));
        let answer = self.script.borrow().search.clone();
        Box::pin(std::future::ready(answer))
    }

    fn add_found(&self, account: AccountKey) -> PortFuture<Result<Added, AddFault>> {
        self.record(ChatCall::AddFound(account));
        let answer = self.script.borrow().add.clone();
        Box::pin(std::future::ready(answer))
    }

    fn read_card(&self, pasted: &PastedCard) -> PortFuture<Result<CardFound, PasteFault>> {
        self.record(ChatCall::ReadCard(pasted.clone()));
        let answer = self.script.borrow().read.clone();
        Box::pin(std::future::ready(answer))
    }

    fn add_card(&self, account: AccountKey) -> PortFuture<Result<Added, AddFault>> {
        self.record(ChatCall::AddCard(account));
        let answer = self.script.borrow().add.clone();
        Box::pin(std::future::ready(answer))
    }

    fn safety_number(&self, account: AccountKey) -> PortFuture<Result<SafetyNumber, NumberFault>> {
        self.record(ChatCall::SafetyNumber(account));
        let answer = self.script.borrow().number.clone();
        Box::pin(std::future::ready(answer))
    }

    fn verify(
        &self,
        account: AccountKey,
        typed: &TypedNumber,
    ) -> PortFuture<Result<Trust, NumberFault>> {
        self.record(ChatCall::Verify(account, typed.clone()));
        let answer = self.script.borrow().verify;
        Box::pin(std::future::ready(answer))
    }

    fn delete_contact(&self, account: AccountKey) -> PortFuture<Result<(), DeleteFault>> {
        self.record(ChatCall::DeleteContact(account));
        let answer = self.script.borrow().delete_contact;
        Box::pin(std::future::ready(answer))
    }

    fn set_alias(
        &self,
        account: AccountKey,
        name: &LocalNameText,
    ) -> PortFuture<Result<(), AliasFault>> {
        self.record(ChatCall::SetAlias(account, name.clone()));
        let answer = self.script.borrow().alias;
        Box::pin(std::future::ready(answer))
    }

    fn clear_alias(&self, account: AccountKey) -> PortFuture<Result<(), AliasFault>> {
        self.record(ChatCall::ClearAlias(account));
        let answer = self.script.borrow().unalias;
        Box::pin(std::future::ready(answer))
    }

    fn contact_profile(
        &self,
        account: AccountKey,
    ) -> PortFuture<Result<Option<ProfileView>, ProfileFault>> {
        self.record(ChatCall::ContactProfile(account));
        let answer = self.script.borrow().contact_profile.clone();
        Box::pin(std::future::ready(answer))
    }

    fn refresh_contact_profile(
        &self,
        account: AccountKey,
    ) -> PortFuture<Result<Option<ProfileView>, ProfileFault>> {
        self.record(ChatCall::RefreshContactProfile(account));
        let answer = self.script.borrow().contact_profile.clone();
        Box::pin(std::future::ready(answer))
    }
}
