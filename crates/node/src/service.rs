// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox rules, independent of the network: what to answer to a
//! [`Request`], and which accepted `Put`s must be replicated.

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_proto::mailbox::{
    ErrorCode, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES, MailboxId, Put, Register, Request,
    Response,
};

use crate::{
    auth::{AuthDecision, GetAuthRequest, MailboxAuth},
    registration::RegisterAuthRequest,
    store::{MailboxStore, PutOutcome},
};

/// The answer to one request plus the follow-up work it implies.
#[derive(Debug, PartialEq, Eq)]
pub struct Handled {
    /// What to send back to the requester.
    pub response: Response,
    /// A blob that was accepted from a client and should be replicated to the
    /// configured peers. `None` for replicas (no forwarding loops), for Gets
    /// and for rejected writes.
    pub replicate: Option<Put>,
}

/// Mailbox logic: store plus the `MailboxAuth` port.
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
    #[must_use]
    pub fn handle(&self, remote: &PeerId, request: Request) -> Handled {
        match request {
            Request::Put(put) => self.put(put),
            Request::Challenge(challenge) => self.challenge(remote, &challenge.mailbox_id),
            Request::Register(register) => self.register(remote, &register),
            Request::Get(get) => {
                let auth = GetAuthRequest::new(
                    &get.mailbox_id,
                    &get.auth_proof,
                    &get.challenge_nonce,
                    &self.local_peer,
                    remote,
                );
                if self.auth.authorize_get(&auth) != AuthDecision::Allow {
                    return Handled::answer(Response::Error(ErrorCode::Denied));
                }
                match self
                    .store
                    .get(&get.mailbox_id, MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES)
                {
                    Ok(blobs) => Handled::answer(Response::Get { blobs }),
                    Err(err) => {
                        tracing::error!(%err, "get failed");
                        Handled::answer(Response::Error(ErrorCode::Internal))
                    }
                }
            }
        }
    }

    /// Asks the `MailboxAuth` port for a challenge. The answer does not depend
    /// on whether the mailbox exists.
    fn challenge(&self, remote: &PeerId, mailbox_id: &MailboxId) -> Handled {
        match self.auth.issue_challenge(mailbox_id, remote) {
            Some(nonce) => Handled::answer(Response::Challenge { nonce }),
            None => Handled::answer(Response::Error(ErrorCode::Denied)),
        }
    }

    /// Hands a `Register` to the `MailboxAuth` port, which checks the proof of
    /// possession and applies the admission policy, and maps its decision to a
    /// response. A registration is never replicated: it is local to this node.
    fn register(&self, remote: &PeerId, register: &Register) -> Handled {
        let auth = RegisterAuthRequest::new(
            &register.mailbox_id,
            &register.public_key,
            &register.proof,
            &register.challenge_nonce,
            &self.local_peer,
            remote,
        );
        Handled::answer(
            self.auth
                .register_mailbox(&auth)
                .error_code()
                .map_or(Response::Register, Response::Error),
        )
    }

    fn put(&self, put: Put) -> Handled {
        match self.store.put(&put.mailbox_id, &put.blob) {
            Ok(PutOutcome::Stored) => Handled {
                response: Response::Put,
                replicate: (!put.replica).then_some(put),
            },
            Ok(PutOutcome::QuotaExceeded) => {
                Handled::answer(Response::Error(ErrorCode::QuotaExceeded))
            }
            Err(err) => {
                tracing::error!(%err, "put failed");
                Handled::answer(Response::Error(ErrorCode::Internal))
            }
        }
    }
}

impl Handled {
    const fn answer(response: Response) -> Self {
        Self {
            response,
            replicate: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use pigeon_proto::{
        challenge::{ChallengeNonce, ChallengeRequest},
        mailbox::Get,
    };

    use super::*;
    use crate::{
        auth::DenyAll,
        registration::RegisterDecision,
        store::{MemoryMailboxStore, StoreLimits},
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

    fn service(auth: Arc<dyn MailboxAuth>, max_blobs: u32) -> MailboxService {
        let store = MemoryMailboxStore::new(StoreLimits {
            max_total_bytes: 1000,
            max_blobs_per_mailbox: max_blobs,
        });
        MailboxService::new(Arc::new(store), auth, PeerId::random())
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
        let svc = service(Arc::new(DenyAll), 10);
        let peer = PeerId::random();
        assert_eq!(
            svc.handle(&peer, put(b"secret", false)).response,
            Response::Put
        );
        // Whatever the proof, DenyAll rejects; an unknown mailbox answers the same.
        for proof in [&b""[..], b"valid-looking", &[0; 64]] {
            assert_eq!(
                svc.handle(&peer, get(proof)).response,
                Response::Error(ErrorCode::Denied)
            );
        }
        let other = Request::Get(Get {
            mailbox_id: MailboxId::new([6; 32]),
            auth_proof: vec![],
            challenge_nonce: nonce(),
        });
        assert_eq!(
            svc.handle(&peer, other).response,
            Response::Error(ErrorCode::Denied)
        );
    }

    fn challenge_request() -> Request {
        Request::Challenge(ChallengeRequest { mailbox_id: id() })
    }

    #[test]
    fn challenge_is_answered_with_the_nonce_the_port_issues() {
        let svc = service(Arc::new(AllowProof(b"good")), 10);
        let handled = svc.handle(&PeerId::random(), challenge_request());
        assert_eq!(handled.response, Response::Challenge { nonce: nonce() });
        assert_eq!(handled.replicate, None);
    }

    #[test]
    fn challenge_is_denied_when_the_port_issues_none() {
        let svc = service(Arc::new(DenyAll), 10);
        assert_eq!(
            svc.handle(&PeerId::random(), challenge_request()).response,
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
    fn register_is_refused_without_an_auth_implementation_that_admits() {
        let svc = service(Arc::new(DenyAll), 10);
        let handled = svc.handle(&PeerId::random(), register_request());
        assert_eq!(handled.response, Response::Error(ErrorCode::Denied));
        assert_eq!(handled.replicate, None);
    }

    #[test]
    fn every_register_decision_maps_to_its_response() {
        struct Decides(RegisterDecision);
        impl MailboxAuth for Decides {
            fn issue_challenge(&self, _: &MailboxId, _: &PeerId) -> Option<ChallengeNonce> {
                None
            }

            fn authorize_get(&self, _: &GetAuthRequest<'_>) -> AuthDecision {
                AuthDecision::Deny
            }

            fn register_mailbox(&self, _: &RegisterAuthRequest<'_>) -> RegisterDecision {
                self.0
            }
        }
        let cases = [
            (RegisterDecision::Registered, Response::Register),
            (RegisterDecision::AlreadyRegistered, Response::Register),
            (
                RegisterDecision::KeyConflict,
                Response::Error(ErrorCode::KeyConflict),
            ),
            (
                RegisterDecision::QuotaExceeded,
                Response::Error(ErrorCode::QuotaExceeded),
            ),
            (
                RegisterDecision::Closed,
                Response::Error(ErrorCode::RegistrationClosed),
            ),
            (RegisterDecision::Denied, Response::Error(ErrorCode::Denied)),
            (
                RegisterDecision::Internal,
                Response::Error(ErrorCode::Internal),
            ),
        ];
        for (decision, expected) in cases {
            let svc = service(Arc::new(Decides(decision)), 10);
            let handled = svc.handle(&PeerId::random(), register_request());
            assert_eq!(handled.response, expected, "{decision:?}");
            assert_eq!(handled.replicate, None);
        }
    }

    #[test]
    fn register_hands_the_port_this_node_as_the_local_peer() {
        struct Recorder(std::sync::Mutex<Vec<(PeerId, PeerId)>>);
        impl MailboxAuth for Recorder {
            fn issue_challenge(&self, _: &MailboxId, _: &PeerId) -> Option<ChallengeNonce> {
                None
            }

            fn authorize_get(&self, _: &GetAuthRequest<'_>) -> AuthDecision {
                AuthDecision::Deny
            }

            fn register_mailbox(&self, request: &RegisterAuthRequest<'_>) -> RegisterDecision {
                self.0
                    .lock()
                    .unwrap()
                    .push((*request.local_peer, *request.remote_peer));
                RegisterDecision::Denied
            }
        }
        let recorder = Arc::new(Recorder(std::sync::Mutex::new(Vec::new())));
        let svc = service(recorder.clone(), 10);
        let remote = PeerId::random();
        let _ = svc.handle(&remote, register_request());
        let seen = recorder.0.lock().unwrap();
        assert_eq!(seen.as_slice(), [(svc.local_peer, remote)]);
    }

    #[test]
    fn get_is_served_when_the_port_allows() {
        let svc = service(Arc::new(AllowProof(b"good")), 10);
        let peer = PeerId::random();
        let _ = svc.handle(&peer, put(b"one", false));
        let _ = svc.handle(&peer, put(b"two", false));
        assert_eq!(
            svc.handle(&peer, get(b"good")).response,
            Response::Get {
                blobs: vec![b"one".to_vec(), b"two".to_vec()]
            }
        );
        assert_eq!(
            svc.handle(&peer, get(b"bad")).response,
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
        let svc = service(recorder.clone(), 10);
        let remote = PeerId::random();
        let _ = svc.handle(&remote, get(b"p"));
        let seen = recorder.0.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1, remote);
        assert_eq!(seen[0].0, svc.local_peer);
    }

    #[test]
    fn client_puts_are_replicated_but_replicas_are_not() {
        let svc = service(Arc::new(DenyAll), 10);
        let peer = PeerId::random();
        let handled = svc.handle(&peer, put(b"x", false));
        assert_eq!(handled.response, Response::Put);
        assert_eq!(
            handled.replicate,
            Some(Put {
                mailbox_id: id(),
                blob: b"x".to_vec(),
                replica: false
            })
        );
        let handled = svc.handle(&peer, put(b"y", true));
        assert_eq!(handled.response, Response::Put);
        assert_eq!(handled.replicate, None);
    }

    #[test]
    fn put_over_quota_is_rejected_explicitly_and_not_replicated() {
        let svc = service(Arc::new(DenyAll), 1);
        let peer = PeerId::random();
        assert_eq!(svc.handle(&peer, put(b"a", false)).response, Response::Put);
        let handled = svc.handle(&peer, put(b"b", false));
        assert_eq!(handled.response, Response::Error(ErrorCode::QuotaExceeded));
        assert_eq!(handled.replicate, None);
    }
}
