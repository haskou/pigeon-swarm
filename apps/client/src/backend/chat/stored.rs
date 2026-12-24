// SPDX-License-Identifier: AGPL-3.0-only
//! The calls of the chat port that serve an account with no node: the person
//! and whether message requests are stored. They read the profile only.

use pigeon_sdk::{HandleError, MessageRequestPageSize, error::SdkError};

use super::super::connector;
use super::alike;
use super::calls::stored;
use super::open::person;
use super::session::{LastRenewal, SharedState, key_of};
use super::username;
use crate::port::chat::{Me, StoredRequests};

/// The port call `own_person`. The library gives a removed device no username,
/// so its person is shown without one; any other error gives no person. The own
/// name is kept for the marks of names that look equal, so it is asked again
/// when it changes too.
pub(super) async fn own_person(shared: &SharedState) -> Option<Me> {
    let handle = stored(shared)?;
    let own = key_of(&shared.borrow().session.as_ref()?.own);
    let network = connector::public_network()?;
    let username = match username::read(&handle, &network, LastRenewal::KeysKept).await {
        Ok(username) => username,
        Err(HandleError::Sdk(SdkError::OwnDeviceRemoved)) => None,
        Err(_) => return None,
    };
    let me = person(&handle, own, username).await.ok()?;
    alike::own_is(shared, &me);
    Some(me)
}

/// The port call `stored_requests`. A list that cannot be read, or that leaves
/// a request out, may hold one.
pub(super) async fn requests(shared: &SharedState) -> StoredRequests {
    let (Some(handle), Ok(one)) = (stored(shared), MessageRequestPageSize::new(1)) else {
        return StoredRequests::Perhaps;
    };
    match handle.message_requests(None, one).await {
        Ok(page) => said_of(page.total(), page.unreadable()),
        Err(_) => StoredRequests::Perhaps,
    }
}

/// What a list of `total` requests that left `unreadable` out says.
const fn said_of(total: usize, unreadable: usize) -> StoredRequests {
    if total == 0 && unreadable == 0 {
        StoredRequests::None
    } else {
        StoredRequests::Perhaps
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_empty_list_that_left_nothing_out_says_that_there_is_no_request() {
        assert_eq!(said_of(0, 0), StoredRequests::None);
        for (total, unreadable) in [(1, 0), (0, 1), (3, 2)] {
            assert_eq!(said_of(total, unreadable), StoredRequests::Perhaps);
        }
    }
}
