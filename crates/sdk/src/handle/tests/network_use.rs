// SPDX-License-Identifier: AGPL-3.0-only
//! `Handle::end_network` and `Handle::use_network_again` as a front end calls them: the inbox of the
//! network closes, no node is asked, an open does not undo the end, and the other network goes on.
//! What ends in the store and in running work is tested below the handle.

use super::{
    fixture::{Home, network, roles, start, within},
    net::Script,
    recheck::connections,
};
use crate::{NetworkUse, NetworkUseEnded, error::SdkError, handle::HandleError};

fn not_in_use<T>(answer: &Result<T, HandleError>) -> bool {
    matches!(answer, Err(HandleError::Sdk(SdkError::NetworkNotInUse)))
}

#[tokio::test]
async fn the_end_closes_the_inbox_of_its_network_alone_and_only_a_new_use_opens_it_again() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        let (public, private) = (network(b"public"), network(b"private"));
        assert!(not_in_use(&handle.end_network(&public, false).await));
        let first = handle.publish_inbox(&public, &roles()).await.unwrap();
        let other = handle.publish_inbox(&private, &roles()).await.unwrap();
        let asked = connections(&script);

        let ended = handle.end_network(&public, false).await.unwrap();

        let expected = NetworkUseEnded {
            unsent_texts: 0,
            copies: 0,
            networks_left: 1,
            revocation_waits: false,
        };
        assert_eq!(ended, expected);
        assert!(not_in_use(&handle.end_network(&public, false).await));
        assert!(not_in_use(&handle.publish_inbox(&public, &roles()).await));
        assert_eq!(connections(&script), asked, "no node was asked");
        let closed = handle.close_receiver(first).await;
        assert!(
            matches!(closed, Err(HandleError::UnknownReceiver)),
            "{closed:?}"
        );
        let read = handle.poll(other).await;
        assert!(read.is_ok(), "{:?}", read.err());

        let used = handle.use_network_again(&public).await.unwrap();
        assert_eq!(used, NetworkUse::Again);
        let used = handle.use_network_again(&public).await.unwrap();
        assert_eq!(used, NetworkUse::WasNotEnded);
        let opened = handle.publish_inbox(&public, &roles()).await.unwrap();
        handle.close_receiver(opened).await.unwrap();
    })
    .await;
}
