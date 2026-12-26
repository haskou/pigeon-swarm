// SPDX-License-Identifier: AGPL-3.0-only
//! The adapter that speaks `/pigeon/directory/0` to a node over libp2p, on the
//! same connection rules as [`crate::libp2p_node`]: one swarm with a fresh
//! in-memory identity, one authenticated connection, the node peer id taken
//! from the handshake only. One request can outlive the call that waited for it (ADR 0021 section
//! 2.14, "The client connection").

use pigeon_net::directory::codec::DirectoryClientCodec;
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};

use pigeon_sdk::{
    error::TransportError,
    port::{DirectoryNode, ViaClient},
};

use crate::{
    offer::directory_offer,
    resolve::Admission,
    transport::{Access, Connection, Sent},
};

/// One authenticated connection to a node, speaking `/pigeon/directory/0`.
pub struct Libp2pDirectoryNode {
    connection: Connection<DirectoryClientCodec>,
    /// The request that a dropped [`DirectoryNode::request_on`] left out.
    left_out: Option<Box<LeftOut>>,
}

/// A request that is out, and stays out when its call is dropped. Not `Debug`: it names an account.
struct LeftOut {
    request: DirectoryRequest,
    sent: Sent<DirectoryResponse>,
    /// It may not be sent once more: it was, after its connection was lost, or it does more than
    /// read, and the node may have done that.
    is_final: bool,
}

impl Libp2pDirectoryNode {
    /// Dials `address` (a multiaddr ending in `/p2p/<peer-id>`) and waits for the handshake.
    /// `floor` is the lowest version of the directory protocol that the connection accepts (ADR
    /// 0012 section 10.2, row V10). `admission` says who wrote `address` and judges every address
    /// a name in it resolves to. `access` is the network that the connection enters.
    ///
    /// # Errors
    /// [`TransportError`] for a floor above the version of this release, a malformed address, a
    /// failed or timed-out dial, a network that the node did not open.
    pub async fn connect_with_floor(
        address: &str,
        floor: u32,
        admission: Admission,
        access: Access<'_>,
    ) -> Result<Self, TransportError> {
        let offer = directory_offer(floor).map_err(TransportError::connect)?;
        Ok(Self {
            connection: Connection::open(address, offer, admission, access).await?,
            left_out: None,
        })
    }
}

impl DirectoryNode for Libp2pDirectoryNode {
    fn node_peer_id(&self) -> Vec<u8> {
        self.connection.peer().to_bytes()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        self.connection.request(request).await
    }

    async fn request_on(
        &mut self,
        request: DirectoryRequest,
        _via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        self.left_out.take_if(|left| left.request != request);
        let reads = matches!(request, DirectoryRequest::FetchRecord { .. });
        let mut is_final = !reads || self.left_out.as_ref().is_some_and(|left| left.is_final);
        loop {
            let left = match &mut self.left_out {
                Some(left) => left,
                empty => empty.insert(Box::new(LeftOut {
                    request: request.clone(),
                    sent: self.connection.send(request.clone()).await?,
                    is_final,
                })),
            };
            let ended = left.sent.answered().await;
            self.left_out = None;
            match ended {
                // The node closes a connection that opened no stream for some time, and this end
                // may not know it yet.
                Err(error) if !is_final && !matches!(error, TransportError::TimedOut) => {
                    is_final = true;
                }
                ended => return ended.map(|answered| answered.response),
            }
        }
    }

    fn is_spent(&self) -> bool {
        self.connection.is_spent()
    }

    fn forget_request(&mut self) {
        self.left_out = None;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

    use libp2p::PeerId;
    use pigeon_crypto::clock::timeout;
    use pigeon_platform::timer::TokioTimer;
    use pigeon_proto::directory::{
        DeviceBundle, KyberPrekey, PrekeyBatch, SignedPrekey,
        limits::{CURVE_PUBLIC_KEY_BYTES, KYBER_PREKEY_BYTES, SIGNATURE_BYTES},
    };
    use pigeon_sdk::directory::{DirectoryClient, FetchKind};
    use tokio::sync::mpsc;

    use super::*;
    use crate::transport::{Answered, Command, Presented, Reply};

    /// The window of one receive of the app.
    const WINDOW: Duration = Duration::from_secs(2);
    const ALICE: [u8; 32] = [1; 32];
    const CAROL: [u8; 32] = [2; 32];

    /// The connection of a receiver that sends this request, whatever its client asks for.
    struct Sends<'node>(&'node mut Libp2pDirectoryNode, DirectoryRequest);

    impl DirectoryNode for Sends<'_> {
        fn node_peer_id(&self) -> Vec<u8> {
            self.0.node_peer_id()
        }

        async fn request(
            &mut self,
            _request: DirectoryRequest,
            via: &ViaClient,
        ) -> Result<DirectoryResponse, TransportError> {
            self.0.request_on(self.1.clone(), via).await
        }
    }

    /// The connection as a receiver uses it: every request goes on with an equal one.
    struct GoesOn<'node>(&'node mut Libp2pDirectoryNode);

    impl DirectoryNode for GoesOn<'_> {
        fn node_peer_id(&self) -> Vec<u8> {
            self.0.node_peer_id()
        }

        async fn request(
            &mut self,
            request: DirectoryRequest,
            via: &ViaClient,
        ) -> Result<DirectoryResponse, TransportError> {
            self.0.request_on(request, via).await
        }
    }

    /// The driver of the connection: the test takes each request and answers it, or leaves it.
    struct Driver(mpsc::Receiver<Command<DirectoryClientCodec>>);

    impl Driver {
        fn connected() -> (Libp2pDirectoryNode, Self) {
            let (commands, queue) = mpsc::channel(8);
            let presented = Arc::new(Mutex::new(Presented {
                peer: PeerId::random(),
                up: true,
            }));
            let node = Libp2pDirectoryNode {
                connection: Connection::over(commands, PeerId::random(), presented),
                left_out: None,
            };
            (node, Self(queue))
        }

        /// The next request that was sent, and where its answer goes.
        fn sent(&mut self) -> (DirectoryRequest, Reply<DirectoryResponse>) {
            match self.0.try_recv() {
                Ok(Command::Request { request, reply }) => (request, reply),
                _ => panic!("a request was sent"),
            }
        }

        /// The account whose record was asked for, and where its answer goes.
        fn asked(&mut self) -> ([u8; 32], Reply<DirectoryResponse>) {
            match self.sent() {
                (DirectoryRequest::FetchRecord { account_id, .. }, reply) => (account_id, reply),
                _ => panic!("a record was asked for"),
            }
        }

        fn assert_nothing_more_asked(&mut self) {
            assert!(self.0.try_recv().is_err(), "nothing more is asked");
        }
    }

    fn answer(reply: Reply<DirectoryResponse>, record: &[u8]) {
        let response = DirectoryResponse::FetchRecord {
            record: record.to_vec(),
        };
        let to = PeerId::random();
        assert!(reply.send(Ok(Answered { response, to })).is_ok());
    }

    fn lose(reply: Reply<DirectoryResponse>) {
        let lost = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert!(reply.send(Err(TransportError::request(lost))).is_ok());
    }

    async fn fetch(
        node: &mut Libp2pDirectoryNode,
        account: [u8; 32],
    ) -> Result<Vec<u8>, TransportError> {
        let mut client = DirectoryClient::new(GoesOn(node));
        client.fetch_record(FetchKind::IdentityDoc, account).await
    }

    /// One window of the app, which ends before the answer.
    async fn cut(node: &mut Libp2pDirectoryNode, account: [u8; 32]) {
        let call = fetch(node, account);
        assert!(timeout(&TokioTimer, WINDOW, call).await.is_err());
    }

    /// A receiver would open a new connection in place of a spent one at each call.
    #[tokio::test]
    async fn a_connection_that_is_up_is_not_spent() {
        let (node, _driver) = Driver::connected();

        assert!(!node.is_spent());
    }

    #[tokio::test(start_paused = true)]
    async fn an_equal_request_goes_on_with_the_one_that_was_left_out() {
        let (mut node, mut driver) = Driver::connected();
        cut(&mut node, ALICE).await;
        cut(&mut node, ALICE).await;
        let (_, reply) = driver.asked();
        driver.assert_nothing_more_asked();

        answer(reply, b"record");

        assert_eq!(fetch(&mut node, ALICE).await, Ok(b"record".to_vec()));
        cut(&mut node, ALICE).await;
        driver.asked();
    }

    #[tokio::test(start_paused = true)]
    async fn another_request_replaces_the_one_that_is_out_and_takes_no_answer_of_it() {
        let (mut node, mut driver) = Driver::connected();
        cut(&mut node, ALICE).await;
        let (_, of_alice) = driver.asked();

        cut(&mut node, CAROL).await;

        assert!(of_alice.is_closed());
        let (account, reply) = driver.asked();
        assert_eq!(account, CAROL);
        answer(reply, b"carol");
        assert_eq!(fetch(&mut node, CAROL).await, Ok(b"carol".to_vec()));
    }

    #[tokio::test(start_paused = true)]
    async fn the_limit_of_a_request_counts_from_its_sending() {
        let (mut node, mut driver) = Driver::connected();
        for _ in 0..14 {
            cut(&mut node, ALICE).await;
        }

        let ended = timeout(&TokioTimer, WINDOW, fetch(&mut node, ALICE)).await;

        assert_eq!(ended.expect("30 s in all"), Err(TransportError::TimedOut));
        driver.asked();
        driver.assert_nothing_more_asked();
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_whose_connection_was_lost_is_asked_anew_once() {
        let (mut node, mut driver) = Driver::connected();
        cut(&mut node, ALICE).await;
        lose(driver.asked().1);
        cut(&mut node, ALICE).await;
        lose(driver.asked().1);

        let ended = fetch(&mut node, ALICE).await;

        assert!(matches!(ended, Err(TransportError::Request(_))));
        driver.assert_nothing_more_asked();
    }

    fn a_batch() -> DirectoryRequest {
        DirectoryRequest::PublishPrekeys(Box::new(PrekeyBatch {
            account_id: ALICE,
            device_id: 1,
            sequence: 1,
            one_time_prekeys: Vec::new(),
            signature: [3; SIGNATURE_BYTES],
        }))
    }

    fn a_bundle() -> DirectoryRequest {
        DirectoryRequest::PublishBundle(Box::new(DeviceBundle {
            account_id: ALICE,
            device_id: 1,
            version: 1,
            registration_id: 1,
            identity_public_key: [5; CURVE_PUBLIC_KEY_BYTES],
            device_auth_public_key: [5; CURVE_PUBLIC_KEY_BYTES],
            signed_prekey: SignedPrekey {
                id: 1,
                public_key: [5; CURVE_PUBLIC_KEY_BYTES],
                signature: [3; SIGNATURE_BYTES],
            },
            kyber_prekey: KyberPrekey {
                id: 1,
                public_key: Box::new([8; KYBER_PREKEY_BYTES]),
                signature: [3; SIGNATURE_BYTES],
            },
            signature: [3; SIGNATURE_BYTES],
        }))
    }

    /// The node may have stored it: only the publisher can tell a second sending from the first.
    #[tokio::test(start_paused = true)]
    async fn a_publication_whose_connection_was_lost_is_not_sent_again() {
        for publication in [a_batch(), a_bundle()] {
            let (mut node, mut driver) = Driver::connected();
            let mut client = DirectoryClient::new(Sends(&mut node, publication.clone()));
            let cut = client.fetch_record(FetchKind::IdentityDoc, ALICE);
            assert!(timeout(&TokioTimer, WINDOW, cut).await.is_err());
            let (sent, reply) = driver.sent();
            assert_eq!(sent, publication);
            lose(reply);

            let ended = client.fetch_record(FetchKind::IdentityDoc, ALICE);
            let ended = timeout(&TokioTimer, WINDOW, ended).await;

            assert!(matches!(ended, Ok(Err(TransportError::Request(_)))));
            driver.assert_nothing_more_asked();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_forgotten_request_is_asked_anew() {
        let (mut node, mut driver) = Driver::connected();
        cut(&mut node, ALICE).await;
        answer(driver.asked().1, b"an old record");

        node.forget_request();
        cut(&mut node, ALICE).await;

        answer(driver.asked().1, b"a new record");
        assert_eq!(fetch(&mut node, ALICE).await, Ok(b"a new record".to_vec()));
    }
}
