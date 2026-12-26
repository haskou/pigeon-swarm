// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on the message requests, and every
//! reason that such a call can fail with.

use super::{ChatCall, ChatDouble};
use crate::port::chat::{
    AcceptFault, Accepted, ListFault, PortFuture, RequestDeleteFault, RequestKey, RequestList,
    RequestSet, RequestTexts, RequestsDeleted, RequestsPort, StrangersFault, TextsFault,
};

every_variant!(pub(crate) ACCEPT_FAULTS: AcceptFault = [
    AcceptFault::HistoryFull,
    AcceptFault::Unreachable,
    AcceptFault::Refused,
    AcceptFault::RecordsDidNotCheck,
    AcceptFault::DeviceRemoved,
    AcceptFault::KeysChanged,
    AcceptFault::Unreadable,
    AcceptFault::Gone,
    AcceptFault::Busy,
    AcceptFault::Closed,
    AcceptFault::Unclassified,
]);

every_variant!(pub(crate) REQUEST_DELETE_FAULTS: RequestDeleteFault = [
    RequestDeleteFault::NotARequest,
    RequestDeleteFault::Accepted,
    RequestDeleteFault::Unreadable,
    RequestDeleteFault::HistoryUnreadable,
    RequestDeleteFault::Store,
    RequestDeleteFault::Closed,
    RequestDeleteFault::Unclassified,
]);

every_variant!(pub(crate) TEXTS_FAULTS: TextsFault = [
    TextsFault::Gone,
    TextsFault::Unreadable,
    TextsFault::Closed,
    TextsFault::Unclassified,
]);

every_variant!(pub(crate) STRANGERS_FAULTS: StrangersFault = [
    StrangersFault::Damaged,
    StrangersFault::Closed,
    StrangersFault::Unclassified,
]);

impl RequestsPort for ChatDouble {
    fn requests(&self) -> PortFuture<Result<RequestList, ListFault>> {
        self.record(ChatCall::Requests);
        let answer = self.script.borrow().requests.clone();
        Box::pin(std::future::ready(answer))
    }

    fn accept_request(&self, request: RequestKey) -> PortFuture<Result<Accepted, AcceptFault>> {
        self.record(ChatCall::AcceptRequest(request));
        let answer = self.script.borrow().accept;
        Box::pin(std::future::ready(answer))
    }

    fn delete_request(&self, request: RequestKey) -> PortFuture<Result<(), RequestDeleteFault>> {
        self.record(ChatCall::DeleteRequest(request));
        let answer = self.script.borrow().delete_request;
        Box::pin(std::future::ready(answer))
    }

    fn delete_requests(
        &self,
        requests: RequestSet,
    ) -> PortFuture<Result<RequestsDeleted, RequestDeleteFault>> {
        self.record(ChatCall::DeleteRequests(requests));
        let answer = self.script.borrow().delete_requests;
        Box::pin(std::future::ready(answer))
    }

    /// The texts of the script for the account of `request`: none for an
    /// account the script says nothing of.
    fn request_texts(&self, request: RequestKey) -> PortFuture<Result<RequestTexts, TextsFault>> {
        self.record(ChatCall::RequestTexts(request));
        let answer = self
            .script
            .borrow()
            .request_texts
            .get(&request.account)
            .cloned()
            .unwrap_or_else(|| Ok(RequestTexts::default()));
        Box::pin(std::future::ready(answer))
    }

    fn refuses_strangers(&self) -> PortFuture<Result<bool, StrangersFault>> {
        self.record(ChatCall::RefusesStrangers);
        let answer = self.script.borrow().refuses_strangers;
        Box::pin(std::future::ready(answer))
    }

    /// A set that works is what the next read answers.
    fn set_refuse_strangers(&self, on: bool) -> PortFuture<Result<(), StrangersFault>> {
        self.record(ChatCall::SetRefuseStrangers(on));
        let mut script = self.script.borrow_mut();
        let answer = script.set_refuse_strangers;
        if answer.is_ok() {
            script.refuses_strangers = Ok(on);
        }
        Box::pin(std::future::ready(answer))
    }
}
