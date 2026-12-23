// SPDX-License-Identifier: AGPL-3.0-only
//! What the double answers to the calls on the message requests, and every
//! reason that such a call can fail with.

use super::{ChatCall, ChatDouble};
use crate::port::chat::{
    AcceptFault, Accepted, ListFault, PortFuture, RequestDeleteFault, RequestKey, RequestList,
    RequestsPort,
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
    RequestDeleteFault::Store,
    RequestDeleteFault::Closed,
    RequestDeleteFault::Unclassified,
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

    fn delete_all_requests(&self) -> PortFuture<Result<usize, RequestDeleteFault>> {
        self.record(ChatCall::DeleteAllRequests);
        let answer = self.script.borrow().delete_requests;
        Box::pin(std::future::ready(answer))
    }
}
