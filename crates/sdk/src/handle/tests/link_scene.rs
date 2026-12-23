// SPDX-License-Identifier: AGPL-3.0-only
//! What the linking tests of the handle start from: a real existing device (a profile on a
//! `SQLCipher` file with real signed records), a real new device that made the bundle of the code,
//! and a handle on that profile whose linking connections reach a scripted node. Only the wire is a
//! double: the checks, the gate, the seal and step four are the library's.

use std::{path::PathBuf, sync::Arc, time::Duration};

use pigeon_crypto::{
    clock::Timer, device_auth::DeviceAuthPublicKey,
    identity_records::linking_bundle::temporary::LINKING_NONCE_BYTES,
};
use pigeon_platform::{
    clock::{ManualClock, SystemClock},
    timer::TokioTimer,
};
use zeroize::Zeroizing;

use super::{
    fixture::runtime,
    net::{Net, Script},
};
use crate::{
    Profile, ProfileError,
    error::SdkError,
    handle::{
        GatePassword, Handle, HandleError, HandleLimits, LinkConfirmation, LinkingCodeText,
        OfferId, OfferStarted,
    },
    identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey,
    linking::{
        OwnLinking, ReplyBody, ReplyEvent,
        test_support::{
            Existing, NewDevice, PROFILE_FILE, PROFILE_PASSWORD, SEED, ScriptedConnector,
            code_text, manual_clock, millis_now, node_address, seal_after_r3,
        },
        write_reply,
    },
    profile::test_mailboxes::add_own_mailbox,
    test_support::seed::{device_id, first_devices},
};

/// A nonce with no uniform run, so a search of a log for it cannot match by accident.
#[allow(
    clippy::cast_possible_truncation,
    reason = "the index of a nonce byte is below 256"
)]
pub(super) const NONCE: [u8; LINKING_NONCE_BYTES] = {
    let mut bytes = [0_u8; LINKING_NONCE_BYTES];
    let mut at = 0;
    while at < LINKING_NONCE_BYTES {
        bytes[at] = 0x91_u8.wrapping_add((at as u8).wrapping_mul(7));
        at += 1;
    }
    bytes
};

/// How the profile of the scene is prepared before the handle takes it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Device {
    /// The records are published and the own mailbox of `public` is held.
    Ready,
    /// The device was listed and then revoked by a list received from another device.
    Removed,
}

/// The existing device behind a handle, the new device, and the node between them.
pub(super) struct LinkScene {
    pub(super) handle: Handle,
    pub(super) script: Arc<Script>,
    /// The scripted node, to read what the existing device put.
    pub(super) node: ScriptedConnector,
    pub(super) code: Zeroizing<String>,
    pub(super) existing: Existing,
    pub(super) new: NewDevice,
    /// The linking state of the profile on the owner thread, to give it the reply a poll would.
    pub(super) state: OwnLinking,
    clock: Arc<ManualClock>,
    folder: tempfile::TempDir,
}

impl LinkScene {
    pub(super) async fn ready() -> Self {
        Self::of(Device::Ready, Duration::ZERO).await
    }

    /// A scene whose code was made `age` ago.
    pub(super) async fn of(device: Device, age: Duration) -> Self {
        Self::made(device, age, Arc::new(TokioTimer)).await
    }

    /// A ready scene whose profile pauses on `timer`, a pause between two puts among them.
    pub(super) async fn pausing_on(timer: Arc<dyn Timer>) -> Self {
        Self::made(Device::Ready, Duration::ZERO, timer).await
    }

    async fn made(device: Device, age: Duration, timer: Arc<dyn Timer>) -> Self {
        let clock = manual_clock();
        let mut existing = Existing::with_seed(SEED, clock.as_ref());
        let made_at = millis_now(clock.as_ref()) - u64::try_from(age.as_millis()).unwrap();
        let new = NewDevice::new(clock.as_ref(), made_at);
        let (address, peer) = node_address();
        let code = code_text(&address, &new.bundle, NONCE);
        let node = ScriptedConnector::serving(&peer, &new.bundle);
        let (folder, profile) = existing.take_profile();
        let profile = profile.with_timer(timer);
        match device {
            Device::Ready => keep_the_records(&profile, &existing),
            Device::Removed => remove_this_device(&profile, &existing),
        }
        add_own_mailbox(&profile, b"public");
        let state = profile.linking().clone();
        let script = Script::new();
        script.serve_linking(node.sibling());
        script.serve_list(existing.device_list.clone());
        let handle = Handle::spawn_on(
            runtime(),
            HandleLimits::default(),
            Arc::new(SystemClock),
            Net(Arc::clone(&script)),
            move || -> Result<Profile, ProfileError> { Ok(profile) },
        )
        .await
        .unwrap();
        Self {
            handle,
            script,
            node,
            code,
            existing,
            new,
            state,
            clock,
            folder,
        }
    }

    /// The path of the database of the existing device.
    pub(super) fn database(&self) -> PathBuf {
        self.folder.path().join(PROFILE_FILE)
    }

    /// An offer of the code of another new device, which the node serves from now on.
    pub(super) async fn offer_another(&mut self) -> OfferStarted {
        let code = self.another_code();
        self.handle.link_offer(code).await.unwrap()
    }

    fn another_code(&mut self) -> LinkingCodeText {
        let new = NewDevice::new(self.clock.as_ref(), millis_now(self.clock.as_ref()));
        let (address, peer) = node_address();
        self.code = code_text(&address, &new.bundle, NONCE);
        self.node = ScriptedConnector::serving(&peer, &new.bundle);
        self.script.serve_linking(self.node.sibling());
        self.new = new;
        self.code_text()
    }

    pub(super) fn code_text(&self) -> LinkingCodeText {
        LinkingCodeText::new(self.code.to_string()).unwrap()
    }

    /// The check code the new device shows, from the bundle it made.
    pub(super) fn shown_check_code(&self) -> String {
        crate::linking_code::CheckCode::of_bundle(&self.new.bundle).to_display_text()
    }

    /// The password that opened the profile, as the gate asks it again.
    pub(super) fn password() -> GatePassword {
        GatePassword::new(PROFILE_PASSWORD).unwrap()
    }

    /// The text of [`LinkScene::wrong_password`].
    pub(super) const WRONG_PASSWORD: &'static str = "not the password of the profile";

    pub(super) fn wrong_password() -> GatePassword {
        GatePassword::new(Self::WRONG_PASSWORD).unwrap()
    }

    /// An offer the user confirmed by comparing the screens.
    pub(super) async fn confirmed_offer(&self) -> OfferId {
        let started = self.handle.link_offer(self.code_text()).await.unwrap();
        self.handle
            .link_confirm(started.offer(), LinkConfirmation::DisplayedMatch)
            .await
            .unwrap();
        started.offer()
    }

    /// The reply of kind "confirmed" the new device seals for `key`, from the provisioning that
    /// the existing device put.
    pub(super) fn confirmed_reply(&self, key: &DeviceAuthPublicKey) -> Vec<u8> {
        let blobs = self.node.put_blobs();
        let [blob] = blobs.as_slice() else {
            panic!("one provisioning was put");
        };
        let mut bound = self
            .new
            .receive(&self.existing, blob, Arc::clone(&self.clock) as _);
        let payload = write_reply(&ReplyBody::Confirmed {
            device_key: &SdkDeviceAuthPublicKey::from_crypto(*key),
            grants: &[],
        })
        .unwrap();
        let sealed = seal_after_r3(&mut bound, &self.existing, &payload);
        crate::linking::test_support::reply_blob(&self.new, sealed)
    }

    /// Gives the linking state the reply a read of the own mailbox would hand to it.
    pub(super) async fn hold_the_reply_of(&self, key: &DeviceAuthPublicKey) {
        let blob = self.confirmed_reply(key);
        let held = self.state.lock().await.handle_reply_blob(&blob);
        assert_eq!(held, Ok(ReplyEvent::Held));
    }
}

/// The records of the account, with this device listed, as a profile that published them.
fn keep_the_records(profile: &Profile, existing: &Existing) {
    profile
        .keep_published_records(
            &existing.account.account_id().unwrap(),
            &existing.identity_doc,
            &existing.device_list,
        )
        .unwrap();
}

/// The first records with this device listed, then a received list that revokes its key.
fn remove_this_device(profile: &Profile, existing: &Existing) {
    let account_id = existing.account.account_id().unwrap();
    let own_key = profile.signer().public_key().unwrap();
    let mut devices = first_devices(profile.device_id().to_crypto(), own_key);
    profile
        .keep_created_records(
            &account_id,
            &existing.identity_doc,
            &existing.signed_list(1, &devices),
            &crate::identity::AccountCreation::for_tests(),
        )
        .unwrap();
    devices
        .add(
            device_id(2),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    devices.revoke(&own_key).unwrap();
    profile
        .observe_received_own_list(
            &account_id,
            existing.doc.keys(),
            &existing.signed_list(2, &devices),
        )
        .unwrap();
    assert_eq!(
        profile.refuse_sending_when_removed().err(),
        Some(SdkError::OwnDeviceRemoved),
        "the device is removed"
    );
}

/// What an error of the handle says of the gate: a refusal that is not `Gate` is not a gate run.
pub(super) fn is_gate_refusal(error: &HandleError) -> bool {
    matches!(error, HandleError::Gate(_))
}
