// SPDX-License-Identifier: AGPL-3.0-only
//! What a [`Messenger`] and a [`Receiver`] do not implement.
//!
//! A messenger borrows the profile of the device and a receiver holds the key of
//! the own mailbox, so neither may be formatted, cloned or serialized: a log line
//! or a copy would carry a key or a second reader of one mailbox cursor.
//! `serde` is a dev-dependency of this crate for its trait paths only, so
//! `Serialize` and `Deserialize` are probed like the others; the probe shows
//! that it can tell a type that implements a trait from one that does not.
//!
//! The connections are the unit-test doubles below, not the libp2p adapter.
//! They implement `Debug` and `Clone` on purpose: a messenger or a receiver
//! that was `Debug` or `Clone` only when its parameters are would pass the
//! negative probes with a double that has neither, so the doubles' own
//! implementations are asserted too.

use std::{
    fmt::{Debug, Display},
    future::Future,
};

use pigeon_crypto::clock::timeout;
use pigeon_crypto::{
    mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    mailbox_write_proof::PutSigner,
};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::mailbox_id::MailboxId;

use super::{Messenger, Receiver};
use crate::{
    error::TransportError,
    port::{NodeConnector, OutboundNode, OwnMailboxNode, PutPermit, SendPermit},
};

/// `true` when `$ty` implements `$bound`. An inherent associated constant that
/// exists only when the bound holds is chosen over the trait constant that is
/// `false` for every type, so the answer is known without a value of the type.
macro_rules! implements {
    ($ty:ty: $bound:path) => {{
        #[allow(dead_code)]
        trait Otherwise {
            const IMPLEMENTED: bool = false;
        }
        impl<T: ?Sized> Otherwise for T {}
        struct Probe<T: ?Sized>(std::marker::PhantomData<T>);
        #[allow(dead_code)]
        impl<T: ?Sized + $bound> Probe<T> {
            const IMPLEMENTED: bool = true;
        }
        <Probe<$ty>>::IMPLEMENTED
    }};
}

/// A connector that opens nothing.
#[derive(Debug, Clone)]
struct Connector;

/// A class U connection that never exists.
#[derive(Debug, Clone)]
struct OwnNode;

/// A class N connection that never exists.
#[derive(Debug, Clone)]
struct OutboundOnly;

impl OwnMailboxNode for OwnNode {
    fn register(
        &mut self,
        _record: &MailboxRegistration,
        _permit: SendPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn fetch(
        &mut self,
        _mailbox_key: &MailboxKey,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn confirm(
        &mut self,
        _mailbox_key: &MailboxKey,
        _confirm_ts_ms: u64,
        _digests: &pigeon_proto::mailbox_v1::MailboxBlobDigests,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

impl OutboundNode for OutboundOnly {
    fn put(
        &mut self,
        _mailbox: &MailboxId,
        _blob: Vec<u8>,
        _write_key: &dyn PutSigner,
        _timestamp_ms: u64,
        _permit: PutPermit<'_>,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

crate::scripted::impl_no_intro_queue!(OutboundOnly);

impl NodeConnector for Connector {
    type Own = OwnNode;
    type Outbound = OutboundOnly;

    fn connect_own(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<OwnNode, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }

    fn connect_outbound(
        &self,
        _address: &str,
    ) -> impl Future<Output = Result<OutboundOnly, TransportError>> + Send {
        std::future::ready(Err(TransportError::TimedOut))
    }
}

crate::scripted::impl_no_directory!(Connector);

type TestMessenger = Messenger<'static, Connector>;
type TestReceiver = Receiver<'static, OwnNode, OutboundOnly>;

#[test]
fn the_probe_tells_an_implemented_trait_from_one_that_is_not() {
    assert!(implements!(String: Debug));
    assert!(implements!(String: Clone));
    assert!(implements!(String: serde::Serialize));
    assert!(implements!(String: serde::de::DeserializeOwned));
    assert!(!implements!(std::sync::MutexGuard<'static, u8>: Clone));
}

#[test]
fn the_doubles_of_the_connections_are_debug_and_clone() {
    assert!(implements!(Connector: Debug));
    assert!(implements!(Connector: Clone));
    assert!(implements!(OwnNode: Debug));
    assert!(implements!(OwnNode: Clone));
    assert!(implements!(OutboundOnly: Debug));
    assert!(implements!(OutboundOnly: Clone));
}

#[test]
fn messenger_and_receiver_have_no_debug_display_or_clone() {
    assert!(!implements!(TestMessenger: Debug));
    assert!(!implements!(TestMessenger: Display));
    assert!(!implements!(TestMessenger: Clone));
    assert!(!implements!(TestReceiver: Debug));
    assert!(!implements!(TestReceiver: Display));
    assert!(!implements!(TestReceiver: Clone));
}

#[test]
fn messenger_and_receiver_are_not_serializable() {
    assert!(!implements!(TestMessenger: serde::Serialize));
    assert!(!implements!(TestMessenger: serde::de::DeserializeOwned));
    assert!(!implements!(TestReceiver: serde::Serialize));
    assert!(!implements!(TestReceiver: serde::de::DeserializeOwned));
}

/// The messenger hands out the re-check of its own profile on the production
/// draws, and the re-check ends at the stop signal with its schedule locked
/// (ADR 0027 O1). The checks themselves are proved in `own_recheck::driver`.
#[tokio::test]
async fn the_re_check_of_a_messenger_runs_until_the_stop_signal() {
    let scene = crate::profile::own_observation::tests::Scene::new();
    let messenger = Messenger::new(
        Connector,
        &scene.profile,
        std::sync::Arc::new(pigeon_platform::clock::SystemClock),
    )
    .unwrap();
    let recheck = messenger
        .own_list_recheck(
            vec![crate::own_recheck::NetworkNodes::new(
                pigeon_proto::identity_records::NetworkId::new(b"public".to_vec()).unwrap(),
                vec!["/ip4/127.0.0.1/tcp/1".to_owned()],
            )],
            crate::own_recheck::RecheckSettings::default(),
        )
        .await;

    timeout(
        &TokioTimer,
        std::time::Duration::from_secs(5),
        recheck.run(std::future::ready(())),
    )
    .await
    .expect("a run whose stop is ready ends before the deadline");
}
