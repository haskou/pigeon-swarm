// SPDX-License-Identifier: AGPL-3.0-only
//! The authorisation of a subscribe (ADR 0036 rule 3 items 3 and 4): the
//! signature over the nonce of this stream, by the key that owns the mailbox or
//! the intro queue.
//!
//! An unknown, removed or unserved id is verified against the stand-in key, so
//! it costs the signature check of a registered id with a bad proof and the
//! answer is the same (ADR 0021 sections 2.4 and 2.5). The result names the
//! registration that was read, so [`SubscribeAuth::still_holds`] can tell, once
//! the stream took its place, that the authorisation did not end meanwhile.

use std::sync::Arc;

use libp2p::PeerId;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, error::CryptoError, intro_notify_proof::IntroNotifySubscribe,
    mailbox_key::MailboxPublicKey, mailbox_notify_proof::MailboxNotifySubscribe,
    mailbox_registration::MailboxRegistration,
};
use pigeon_platform::error_chain::chain_text;
use pigeon_proto::{challenge::ChallengeNonce, mailbox_v1::notify::NotifySubscribe};

use super::hub::NoticeKey;
use crate::{intro::IntroService, registry::MailboxRegistry};

/// The stand-in mailbox key could not be made.
#[derive(Debug, thiserror::Error)]
#[error("cannot generate the stand-in mailbox key")]
pub struct SubscribeAuthSetupError(#[from] CryptoError);

/// The owner a subscribe was authorised by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    Mailbox(MailboxRegistration),
    Intro(DeviceAuthPublicKey),
}

/// A subscribe whose proof verified under the key of its registration.
#[derive(Debug, Clone, Copy)]
pub struct Authorised {
    key: NoticeKey,
    owner: Owner,
}

impl Authorised {
    /// What the stream is for.
    #[must_use]
    pub const fn key(&self) -> NoticeKey {
        self.key
    }
}

/// Verifies subscribes for the node `node_peer_id`. Its calls read stores and
/// verify a signature: they run on a blocking thread, never on the swarm loop.
pub struct SubscribeAuth {
    node_peer_id: Vec<u8>,
    registry: Arc<dyn MailboxRegistry>,
    intro: Option<Arc<IntroService>>,
    stand_in_key: MailboxPublicKey,
}

impl SubscribeAuth {
    /// A verifier over `registry` and, when this node serves intro queues,
    /// `intro`. `node_peer_id` is the identity its connections authenticate,
    /// which the proofs are bound to (never a value from a message).
    ///
    /// # Errors
    /// [`SubscribeAuthSetupError`] when the stand-in key cannot be made.
    pub fn new(
        node_peer_id: &PeerId,
        registry: Arc<dyn MailboxRegistry>,
        intro: Option<Arc<IntroService>>,
    ) -> Result<Self, SubscribeAuthSetupError> {
        Ok(Self {
            node_peer_id: node_peer_id.to_bytes(),
            registry,
            intro,
            stand_in_key: MailboxPublicKey::stand_in()?,
        })
    }

    /// Checks the proof of `subscribe` against the nonce of its stream: the
    /// stream it authorises, or `None` for every refusal alike (an unknown id,
    /// a removed registration, a bad proof, a device id outside 1 to 127, a
    /// node that serves no intro queue).
    #[must_use]
    pub fn verify(
        &self,
        subscribe: &NotifySubscribe,
        nonce: &ChallengeNonce,
    ) -> Option<Authorised> {
        match subscribe {
            NotifySubscribe::Mailbox(layout) => self.verify_mailbox(layout, nonce),
            NotifySubscribe::Intro(layout) => self.verify_intro(layout, nonce),
        }
    }

    /// Whether the registration `authorised` was read from is still the one the
    /// node holds. A stream calls it after it took its place: a registration
    /// that was rotated or removed before the place existed closed no stream,
    /// and this is what ends it.
    #[must_use]
    pub fn still_holds(&self, authorised: &Authorised) -> bool {
        match (authorised.key, authorised.owner) {
            (NoticeKey::Mailbox(mailbox_id), Owner::Mailbox(held)) => {
                self.registration(&mailbox_id) == Some(held)
            }
            (
                NoticeKey::Intro {
                    account_id,
                    device_id,
                },
                Owner::Intro(held),
            ) => {
                self.intro
                    .as_ref()
                    .and_then(|intro| intro.notify_owner(&account_id, device_id))
                    == Some(held)
            }
            (NoticeKey::Mailbox(_), Owner::Intro(_))
            | (NoticeKey::Intro { .. }, Owner::Mailbox(_)) => false,
        }
    }

    fn registration(
        &self,
        mailbox_id: &pigeon_proto::mailbox_id::MailboxId,
    ) -> Option<MailboxRegistration> {
        match self.registry.registration(mailbox_id) {
            Ok(registration) => registration,
            Err(error) => {
                tracing::error!(error = %chain_text(&error), "mailbox registry lookup failed; denying the subscribe");
                None
            }
        }
    }

    fn verify_mailbox(
        &self,
        layout: &pigeon_proto::mailbox_v1::notify::MailboxNotifySubscribe,
        nonce: &ChallengeNonce,
    ) -> Option<Authorised> {
        let subscribe = MailboxNotifySubscribe::from_wire(layout).ok()?;
        let held = self.registration(subscribe.mailbox_id());
        let key = held
            .as_ref()
            .map_or(&self.stand_in_key, |held| held.mailbox_public_key());
        let proof_is_valid = subscribe.verify(key, &self.node_peer_id, nonce).is_ok();
        // `black_box` makes the verify result observable on every path, so a
        // release build cannot sink the stand-in verify when the key is absent.
        let proof_is_valid = std::hint::black_box(proof_is_valid);
        let held = held.filter(|_| proof_is_valid)?;
        Some(Authorised {
            key: NoticeKey::Mailbox(*subscribe.mailbox_id()),
            owner: Owner::Mailbox(held),
        })
    }

    fn verify_intro(
        &self,
        layout: &pigeon_proto::mailbox_v1::notify::IntroNotifySubscribe,
        nonce: &ChallengeNonce,
    ) -> Option<Authorised> {
        let subscribe = IntroNotifySubscribe::from_wire(layout).ok()?;
        let intro = self.intro.as_ref()?;
        let owner = intro.verify_notify(&subscribe, &self.node_peer_id, nonce)?;
        Some(Authorised {
            key: NoticeKey::Intro {
                account_id: *subscribe.account_id(),
                device_id: subscribe.device_id(),
            },
            owner: Owner::Intro(owner),
        })
    }
}
