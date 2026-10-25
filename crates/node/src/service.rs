// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox rules of `/pigeon/mailbox/0`, independent of the network: what
//! to answer to a [`Request`].
//!
//! This protocol no longer registers anything and no longer accepts a `Put`
//! (ADR 0021 sections 2.5, 2.6 and 2.12): a `/0` `Put` carries no write proof
//! and `/1` `Get` serves the same store, so nothing can reach the mailboxes
//! except through the verified write of `/pigeon/mailbox/1`
//! ([`crate::mailbox_v1`]). There is no `/0` write handler, no forwarding to
//! peers and no replication flag: a `/0` `Put` and a `/0` `Register` (a
//! device-key proof; the `Register` of ADR 0021 section 2.3 is a request of
//! `/1`, answered by
//! [`RegistrationService`](crate::registration::RegistrationService)) get the
//! one refusal without touching the store or the auth port.

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_proto::mailbox::{
    ErrorCode, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES, MailboxId, Request, Response,
};

use crate::{
    auth::{AuthDecision, GetAuthRequest, MailboxAuth},
    store::MailboxStore,
};

/// Mailbox logic of `/pigeon/mailbox/0`: the store (for a `Get`) plus the
/// `MailboxAuth` port.
#[derive(Clone)]
pub struct MailboxService {
    store: Arc<dyn MailboxStore>,
    auth: Arc<dyn MailboxAuth>,
    local_peer: PeerId,
}

impl MailboxService {
    /// Builds the service for the node `local_peer`.
    #[must_use]
    pub fn new(
        store: Arc<dyn MailboxStore>,
        auth: Arc<dyn MailboxAuth>,
        local_peer: PeerId,
    ) -> Self {
        Self {
            store,
            auth,
            local_peer,
        }
    }

    /// Answers a request from the authenticated peer `remote`.
    ///
    /// A `Get` is checked with [`MailboxAuth`] *before* the store is touched,
    /// so the answer for an unknown mailbox and for a bad proof is the same.
    /// A `Put` and a `Register` are refused whatever they carry.
    #[must_use]
    pub fn handle(&self, remote: &PeerId, request: Request) -> Response {
        match request {
            Request::Put(_) | Request::Register(_) => Response::Error(ErrorCode::Denied),
            Request::Challenge(challenge) => self.challenge(remote, &challenge.mailbox_id),
            Request::Get(get) => {
                let auth = GetAuthRequest::new(
                    &get.mailbox_id,
                    &get.auth_proof,
                    &get.challenge_nonce,
                    &self.local_peer,
                    remote,
                );
                if self.auth.authorize_get(&auth) != AuthDecision::Allow {
                    return Response::Error(ErrorCode::Denied);
                }
                match self
                    .store
                    .get(&get.mailbox_id, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES)
                {
                    Ok(blobs) => Response::Get { blobs },
                    Err(err) => {
                        tracing::error!(%err, "get failed");
                        Response::Error(ErrorCode::Internal)
                    }
                }
            }
        }
    }

    /// Asks the `MailboxAuth` port for a challenge. The answer does not depend
    /// on whether the mailbox exists.
    fn challenge(&self, remote: &PeerId, mailbox_id: &MailboxId) -> Response {
        match self.auth.issue_challenge(mailbox_id, remote) {
            Some(nonce) => Response::Challenge { nonce },
            None => Response::Error(ErrorCode::Denied),
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_proto::{
        challenge::{ChallengeNonce, ChallengeRequest},
        mailbox::{Get, Put, Register},
    };

    use super::*;
    use crate::{
        auth::DenyAll,
        store::{MemoryMailboxStore, StoreLimits, tests::put as store_blob},
    };

    /// Test-only port implementation: allows exactly one proof.
    struct AllowProof(&'static [u8]);

    impl MailboxAuth for AllowProof {
        fn issue_challenge(&self, _: &MailboxId, _: &PeerId) -> Option<ChallengeNonce> {
            Some(nonce())
        }

        fn authorize_get(&self, request: &GetAuthRequest<'_>) -> AuthDecision {
            if request.auth_proof == self.0 {
                AuthDecision::Allow
            } else {
                AuthDecision::Deny
            }
        }
    }

    fn nonce() -> ChallengeNonce {
        ChallengeNonce::new([4; 32])
    }

    fn service(
        auth: Arc<dyn MailboxAuth>,
        max_blobs: u32,
    ) -> (MailboxService, Arc<dyn MailboxStore>) {
        let store: Arc<dyn MailboxStore> = Arc::new(MemoryMailboxStore::new(StoreLimits {
            max_total_bytes: 1000,
            max_blobs_per_mailbox: max_blobs,
        }));
        (
            MailboxService::new(store.clone(), auth, PeerId::random()),
            store,
        )
    }

    fn id() -> MailboxId {
        MailboxId::new([5; 32])
    }

    fn put(blob: &[u8], replica: bool) -> Request {
        Request::Put(Put {
            mailbox_id: id(),
            blob: blob.to_vec(),
            replica,
        })
    }

    fn get(proof: &[u8]) -> Request {
        Request::Get(Get {
            mailbox_id: id(),
            auth_proof: proof.to_vec(),
            challenge_nonce: nonce(),
        })
    }

    #[test]
    fn get_is_denied_without_an_auth_implementation() {
        let (svc, store) = service(Arc::new(DenyAll), 10);
        let peer = PeerId::random();
        store_blob(store.as_ref(), &id(), b"secret");
        // Whatever the proof, DenyAll rejects; an unknown mailbox answers the same.
        for proof in [&b""[..], b"valid-looking", &[0; 64]] {
            assert_eq!(
                svc.handle(&peer, get(proof)),
                Response::Error(ErrorCode::Denied)
            );
        }
        let other = Request::Get(Get {
            mailbox_id: MailboxId::new([6; 32]),
            auth_proof: vec![],
            challenge_nonce: nonce(),
        });
        assert_eq!(svc.handle(&peer, other), Response::Error(ErrorCode::Denied));
    }

    fn challenge_request() -> Request {
        Request::Challenge(ChallengeRequest { mailbox_id: id() })
    }

    #[test]
    fn challenge_is_answered_with_the_nonce_the_port_issues() {
        let (svc, _) = service(Arc::new(AllowProof(b"good")), 10);
        assert_eq!(
            svc.handle(&PeerId::random(), challenge_request()),
            Response::Challenge { nonce: nonce() }
        );
    }

    #[test]
    fn challenge_is_denied_when_the_port_issues_none() {
        let (svc, _) = service(Arc::new(DenyAll), 10);
        assert_eq!(
            svc.handle(&PeerId::random(), challenge_request()),
            Response::Error(ErrorCode::Denied)
        );
    }

    fn register_request() -> Request {
        Request::Register(Register {
            mailbox_id: id(),
            public_key: [5; 33],
            proof: vec![1; 64],
            challenge_nonce: nonce(),
        })
    }

    #[test]
    fn a_v0_register_is_denied_whatever_the_auth_port_would_allow() {
        // `/pigeon/mailbox/0` registers nobody (ADR 0021 section 2.12): the
        // answer does not depend on what the auth port would allow for a `Get`.
        let (svc, _) = service(Arc::new(AllowProof(b"good")), 10);
        assert_eq!(
            svc.handle(&PeerId::random(), register_request()),
            Response::Error(ErrorCode::Denied)
        );
    }

    #[test]
    fn a_v0_register_does_not_touch_the_store() {
        let (svc, store) = service(Arc::new(DenyAll), 10);
        let peer = PeerId::random();
        let _ = svc.handle(&peer, register_request());
        assert_eq!(store.blob_count(&id()).unwrap(), 0);
        // The mailbox did not become writable or readable by the attempt.
        assert_eq!(
            svc.handle(&peer, get(b"good")),
            Response::Error(ErrorCode::Denied)
        );
    }

    #[test]
    fn get_is_served_when_the_port_allows() {
        let (svc, store) = service(Arc::new(AllowProof(b"good")), 10);
        let peer = PeerId::random();
        store_blob(store.as_ref(), &id(), b"one");
        store_blob(store.as_ref(), &id(), b"two");
        assert_eq!(
            svc.handle(&peer, get(b"good")),
            Response::Get {
                blobs: vec![b"one".to_vec(), b"two".to_vec()]
            }
        );
        assert_eq!(
            svc.handle(&peer, get(b"bad")),
            Response::Error(ErrorCode::Denied)
        );
    }

    #[test]
    fn port_receives_the_remote_and_local_peer() {
        struct Recorder(std::sync::Mutex<Vec<(PeerId, PeerId)>>);
        impl MailboxAuth for Recorder {
            fn issue_challenge(&self, _: &MailboxId, _: &PeerId) -> Option<ChallengeNonce> {
                None
            }

            fn authorize_get(&self, request: &GetAuthRequest<'_>) -> AuthDecision {
                self.0
                    .lock()
                    .unwrap()
                    .push((*request.local_peer, *request.remote_peer));
                AuthDecision::Deny
            }
        }
        let recorder = Arc::new(Recorder(std::sync::Mutex::new(Vec::new())));
        let (svc, _) = service(recorder.clone(), 10);
        let remote = PeerId::random();
        let _ = svc.handle(&remote, get(b"p"));
        let seen = recorder.0.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, remote);
        assert_eq!(seen[0].0, svc.local_peer);
    }

    #[test]
    fn a_v0_put_is_denied_whatever_its_replica_flag() {
        let (svc, _) = service(Arc::new(DenyAll), 10);
        let peer = PeerId::random();
        for replica in [false, true] {
            assert_eq!(
                svc.handle(&peer, put(b"x", replica)),
                Response::Error(ErrorCode::Denied)
            );
        }
    }

    /// PS-497, third criterion: the negative test that a `/0` `Put` stores
    /// nothing and a `Get` the port allows returns no blob. The planted bug of
    /// the mutation control is a `/0` `Put` that stores the blob.
    #[test]
    fn a_v0_put_stores_nothing_so_a_get_the_port_allows_finds_no_blob() {
        let (svc, store) = service(Arc::new(AllowProof(b"good")), 10);
        let peer = PeerId::random();
        let _ = svc.handle(&peer, put(b"planted", false));
        let _ = svc.handle(&peer, put(b"planted", true));
        assert_eq!(store.blob_count(&id()).unwrap(), 0);
        assert_eq!(
            svc.handle(&peer, get(b"good")),
            Response::Get { blobs: vec![] }
        );
    }
}
