// SPDX-License-Identifier: AGPL-3.0-only
//! A profile on disk with a real account, a [`Handle`] opened on the in-memory network, and the
//! own device lists that the directory of that network serves to the re-check (ADR 0027 open point
//! O1). A front end drives it to see a change of the own device list while the app is open: the
//! records and signatures are the real ones, and only the transport is a double.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use pigeon_crypto::{account::AccountId, mothers};
use pigeon_platform::{
    clock::{ManualClock, SystemClock},
    monotonic::ManualMonotonicClock,
};
use pigeon_proto::directory::RecordKind;

use super::{account::TestAccount, joined_handle::JoinedHandle, mesh::Mesh, seed};
use crate::{
    handle::{Handle, HandleError, HandleLimits},
    new_device_draft::ProfileEnvironment,
    profile::{Profile, ProfileError},
};

/// The password of the profile of the scene.
const PASSWORD: &[u8] = b"own device scene test password";

/// The time the scene starts at, in Unix seconds: a day in 2027.
const NOW_SECONDS: u64 = 1_800_000_000;

/// One minute past the longest interval of the re-check (ADR 0027 open point O1: 45 minutes).
const PAST_EVERY_INTERVAL: Duration = Duration::from_mins(46);

/// The id of the device that a served list adds.
const OTHER_DEVICE: u8 = 2;

/// The scene: the profile of one account at the Argon2id test cost, whose first list names this
/// device alone, and a network whose directory serves no list until a call below names one.
///
/// A handle opened by [`OwnDeviceScene::open`] runs on a clock that stands still. Its first check
/// runs when the re-check starts and finds the list served then; a list served after that check is
/// found only after [`OwnDeviceScene::advance_recheck`].
///
/// The drop of the scene closes every handle it opened and joins their owner threads
/// ([`JoinedHandle`]), so a test that fails with a handle still held ends with its own message.
pub struct OwnDeviceScene {
    path: PathBuf,
    mesh: Mesh,
    monotonic: ManualMonotonicClock,
    account: AccountId,
    adding: Vec<u8>,
    removing: Vec<u8>,
    /// A clone of every handle that `open` gave out, for the drop.
    opened: Mutex<Vec<JoinedHandle>>,
}

impl OwnDeviceScene {
    /// Creates the profile file `profile.db` in `folder` and the lists the directory can serve:
    /// one that adds another device, and one that adds another device and revokes this one.
    ///
    /// # Panics
    /// When the profile cannot be created in `folder`.
    #[must_use]
    pub fn create(folder: &Path) -> Self {
        let path = folder.join("profile.db");
        let clock = ManualClock::at_unix_secs(NOW_SECONDS);
        let profile = Profile::open_or_create_in(
            &path,
            PASSWORD,
            mothers::provisioning_a(),
            &environment(&clock, &ManualMonotonicClock::stopped()),
        )
        .expect("the profile of the scene is created");
        let keys = TestAccount::provisioning_a();
        keys.keep_first_records(&profile);
        let (adding, removing) = lists(&keys, &profile);
        drop(profile);
        Self {
            path,
            mesh: Mesh::default(),
            monotonic: ManualMonotonicClock::stopped(),
            account: keys.account_id(),
            adding,
            removing,
            opened: Mutex::default(),
        }
    }

    /// Opens a handle on the profile and the network of the scene. Its owner thread runs on a
    /// paused clock, so the re-check ticks come as soon as the thread is idle. The scene keeps a
    /// clone: the drop of the handle given out does not end the thread, a close or the drop of the
    /// scene does.
    ///
    /// # Errors
    /// As [`Handle::spawn`].
    pub async fn open(&self) -> Result<Handle, HandleError> {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        runtime.enable_all().start_paused(true);
        let (path, monotonic) = (self.path.clone(), self.monotonic.clone());
        let handle = Handle::spawn_on(
            runtime,
            HandleLimits::default(),
            Arc::new(SystemClock),
            self.mesh.clone(),
            move || open_profile(&path, &monotonic),
        )
        .await?;
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(JoinedHandle::new(handle.clone()));
        Ok(handle)
    }

    /// The directory serves the list that adds another device to the account.
    pub fn serve_list_that_adds_a_device(&self) {
        self.serve(self.adding.clone());
    }

    /// The directory serves the list that revokes this device and lists another one.
    pub fn serve_list_that_removes_this_device(&self) {
        self.serve(self.removing.clone());
    }

    /// Moves the clock of the re-check past its longest interval: the next tick of an open
    /// handle asks the directory.
    pub fn advance_recheck(&self) {
        self.monotonic.advance(PAST_EVERY_INTERVAL);
    }

    fn serve(&self, list: Vec<u8>) {
        self.mesh
            .serve_record(*self.account.as_bytes(), RecordKind::DeviceList, list);
    }
}

/// The environment of the scene: the test cost, `clock` as the wall clock and `monotonic` as the
/// clock the re-check is timed on.
fn environment(clock: &ManualClock, monotonic: &ManualMonotonicClock) -> ProfileEnvironment {
    ProfileEnvironment::for_open()
        .test_cost()
        .with_wall_clock(clock.wall_clock())
        .with_linking_clocks(Arc::new(SystemClock), Arc::new(monotonic.clone()))
}

/// The profile of the scene, opened from its file.
fn open_profile(path: &Path, monotonic: &ManualMonotonicClock) -> Result<Profile, ProfileError> {
    let clock = ManualClock::at_unix_secs(NOW_SECONDS);
    Profile::open_or_create_in(
        path,
        PASSWORD,
        mothers::provisioning_a(),
        &environment(&clock, monotonic),
    )
}

/// The list that adds a device, and the list that adds it and revokes the device of `profile`,
/// both signed by `keys` at version 2.
fn lists(keys: &TestAccount, profile: &Profile) -> (Vec<u8>, Vec<u8>) {
    let mut devices = TestAccount::first_devices(profile);
    devices
        .add(
            seed::device_id(OTHER_DEVICE),
            mothers::device_auth_public_key(),
        )
        .expect("the device is added");
    let adding = keys.list(2, &devices);
    devices
        .revoke(&profile.signer().public_key().expect("the device key"))
        .expect("this device is revoked");
    (adding, keys.list(2, &devices))
}

#[cfg(test)]
mod tests;
