// SPDX-License-Identifier: AGPL-3.0-only
//! The custodian lookup of an intro subscribe that fails at its port: the real service, the real
//! signed subscribe and the real check of the node, with a device store that cannot answer. The
//! check refuses the subscribe, which the stream answers `DENIED` before it takes a place
//! (`notify/stream.rs`, `decide`), and one warning says why.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use libp2p::PeerId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{challenge::ChallengeNonce, mailbox_v1::limits::ACCOUNT_ID_BYTES};

use super::super::{IntroPorts, IntroService};
use crate::{
    challenge::{ChallengeBook, ChallengeLimits, test_prefixes},
    directory::test_support::{Account, Device},
    intro::{
        IntroLimits, IntroSettings, IntroStore,
        adapters::{
            CryptoIntroConfirmVerifier, CryptoIntroQueueKeys, CryptoIntroReadVerifier,
            CryptoLinkingConfirmVerifier,
        },
        ports::{IntroDevices, IntroPortError},
    },
    logging::{subscriber, test_support::Capture},
    nonce_source::tests::test_source,
    notify::SubscribeAuth,
    registry::MemoryMailboxRegistry,
};

const NONCE: ChallengeNonce = ChallengeNonce::new([9; 32]);

/// The device store of a node that is the custodian of one device, and that can be made to fail
/// the way a store does: the port answers an error and no key.
struct Devices {
    key: DeviceAuthPublicKey,
    failing: AtomicBool,
}

impl IntroDevices for Devices {
    fn custodian_key(
        &self,
        _account_id: &[u8; ACCOUNT_ID_BYTES],
        _device_id: u8,
    ) -> Result<Option<DeviceAuthPublicKey>, IntroPortError> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(IntroPortError);
        }
        Ok(Some(self.key))
    }
}

fn service(node: &PeerId, devices: Arc<Devices>) -> Arc<IntroService> {
    let clock = Arc::new(ManualClock::at_unix_secs(1_800_000_000));
    let challenges = Arc::new(
        ChallengeBook::new(
            ChallengeLimits {
                ttl: Duration::from_secs(30),
                max_outstanding: 16,
                max_per_peer: 8,
                max_per_prefix: 8,
                prefixes: test_prefixes(56),
            },
            clock.clone(),
            test_source(),
        )
        .unwrap(),
    );
    Arc::new(
        IntroService::new(
            IntroLimits::new(IntroSettings {
                budget_bytes: 16 * 1024 * 1024,
                linking_reserve_bytes: 1024 * 1024,
                max_blobs_per_queue: 100,
                prefix_queue_divisor: 4,
                expiry_days: 30,
                requester_per_hour: 60,
                requester_burst: 20,
                target_per_hour: 1_000,
                prefix_per_hour: 1_000,
                prefix_burst: 100,
            })
            .unwrap(),
            IntroStore::open_in_memory().unwrap(),
            IntroPorts {
                challenges,
                devices,
                queue_keys: Arc::new(CryptoIntroQueueKeys),
                verifier: Arc::new(CryptoIntroReadVerifier::new(node)),
                confirm_verifier: Arc::new(CryptoLinkingConfirmVerifier::new(node)),
                intro_confirm_verifier: Arc::new(CryptoIntroConfirmVerifier::new(node)),
                clock,
            },
        )
        .unwrap(),
    )
}

#[test]
fn a_failing_custodian_lookup_denies_a_valid_subscribe_and_warns_once() {
    let (node, account, device) = (PeerId::random(), Account::alice(), Device::new(1));
    let devices = Arc::new(Devices {
        key: device.public_key(),
        failing: AtomicBool::new(false),
    });
    let intro = service(&node, devices.clone());
    let auth = SubscribeAuth::new(
        &node,
        Arc::new(MemoryMailboxRegistry::new()),
        Some(intro.clone()),
    )
    .unwrap();
    let subscribe = device.intro_notify_subscribe(&account, &node, &NONCE);
    assert!(
        auth.verify(&subscribe, &NONCE).is_some(),
        "the same subscribe is authorised while the store answers"
    );

    devices.failing.store(true, Ordering::SeqCst);
    let capture = Capture::default();
    let authorised = tracing::subscriber::with_default(subscriber(capture.clone(), None), || {
        auth.verify(&subscribe, &NONCE)
    });

    assert!(authorised.is_none(), "the subscribe is denied");
    let log = capture.text();
    assert_eq!(
        log.matches("the intro custodian lookup failed; answering DENIED")
            .count(),
        1,
        "{log}"
    );
    assert_eq!(log.matches("WARN").count(), 1, "{log}");
}
