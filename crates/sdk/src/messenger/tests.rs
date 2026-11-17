// SPDX-License-Identifier: AGPL-3.0-only
//! What a [`Messenger`] and a [`Receiver`] do not implement (card PS-438, H5).
//!
//! A messenger borrows the profile of the device and a receiver holds the key of
//! the own mailbox, so neither may be formatted, cloned or serialized: a log line
//! or a copy would carry a key or a second reader of one mailbox cursor.
//! `Serialize` cannot be probed because `serde` is no dependency of this crate, so
//! no `Serialize` impl can exist; the probe below shows that it can tell a type
//! that implements a trait from one that does not.

use std::fmt::{Debug, Display};

use super::{Messenger, Receiver};
use crate::libp2p_node::{ClassN, ClassU, Libp2pConnector, Libp2pNode};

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

type TestMessenger = Messenger<'static, Libp2pConnector>;
type TestReceiver = Receiver<'static, Libp2pNode<ClassU>, Libp2pNode<ClassN>>;

#[test]
fn the_probe_tells_an_implemented_trait_from_one_that_is_not() {
    assert!(implements!(String: Debug));
    assert!(implements!(String: Clone));
    assert!(!implements!(std::sync::MutexGuard<'static, u8>: Clone));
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

/// The messenger hands out the re-check of its own profile on the production
/// draws, and the re-check ends at the stop signal with its schedule locked
/// (ADR 0027 O1). The checks themselves are proved in `own_recheck::driver`.
#[tokio::test]
async fn the_re_check_of_a_messenger_runs_until_the_stop_signal() {
    let scene = crate::profile::own_observation::tests::Scene::new();
    let messenger = Messenger::new(
        Libp2pConnector,
        &scene.profile,
        std::sync::Arc::new(pigeon_platform::clock::SystemClock),
    )
    .unwrap();
    let recheck = messenger.own_list_recheck(
        vec![crate::own_recheck::NetworkNodes::new(
            pigeon_proto::identity_records::NetworkId::new(b"public".to_vec()).unwrap(),
            vec!["/ip4/127.0.0.1/tcp/1".to_owned()],
        )],
        crate::own_recheck::RecheckSettings::default(),
        std::sync::Arc::new(pigeon_platform::monotonic::ManualMonotonicClock::stopped()),
    );

    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        recheck.run(std::future::ready(())),
    )
    .await
    .expect("a run whose stop is ready ends before the deadline");
}
