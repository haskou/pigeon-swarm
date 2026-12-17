// SPDX-License-Identifier: AGPL-3.0-only
//! The refusal of an unlock and the one open of Try anyway through the owned handle: the open runs
//! in the owner thread, so its refusal comes back as `OpenFailed` with the same class, and its
//! token goes into the next opener (ADR 0002 section 2.4.1 rules a to d).

use std::sync::Arc;

use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock};

use super::{
    fixture::{Home, PASSWORD, runtime, within},
    net::{Net, Script},
};
use crate::{
    Profile, ProfileError,
    handle::{Handle, HandleError, HandleLimits},
    new_device_draft::ProfileEnvironment,
    profile::{TryAnyway, UnlockRefusal, tests::unlock_refusal::LOW_MEMORY},
};

fn low_memory() -> ProfileEnvironment {
    ProfileEnvironment::with_ports(
        Box::new(LOW_MEMORY),
        Box::new(ManualMonotonicClock::stopped()),
    )
}

/// The handle over the profile of `home`, opened by `open` in the owner thread.
async fn spawn(
    script: &Arc<Script>,
    open: impl FnOnce() -> Result<Profile, ProfileError> + Send + 'static,
) -> Result<Handle, HandleError> {
    Handle::spawn_on(
        runtime(),
        HandleLimits::default(),
        Arc::new(SystemClock),
        Net(Arc::clone(script)),
        open,
    )
    .await
}

fn refusal_of(error: HandleError) -> ProfileError {
    match error {
        HandleError::OpenFailed(refused) => refused,
        other => panic!("the open failed in the owner thread, got {other:?}"),
    }
}

#[tokio::test]
async fn the_handle_gives_the_refusal_for_memory_and_its_token_opens_the_profile_once() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        drop((home.opener())().unwrap());
        let path = home.path();

        let plain = path.clone();
        let refused = refusal_of(
            spawn(&script, move || {
                Profile::open_existing_in(&plain, PASSWORD, &low_memory())
            })
            .await
            .err()
            .expect("a reading below the check refuses the plain open"),
        );
        assert!(matches!(
            refused.unlock_refusal(),
            Some(UnlockRefusal::NotEnoughMemory(_))
        ));
        let token: TryAnyway = refused
            .try_anyway()
            .expect("a refusal for memory gives a token");

        let anyway = path.clone();
        let handle = spawn(&script, move || {
            Profile::open_existing_anyway_in(&anyway, PASSWORD, &low_memory(), token)
        })
        .await
        .expect("the token open derives the root key in the owner thread");
        handle.close().await.unwrap();

        let again = refusal_of(
            spawn(&script, move || {
                Profile::open_existing_in(&path, PASSWORD, &low_memory())
            })
            .await
            .err()
            .expect("the next plain open checks the reading again"),
        );
        assert!(matches!(
            again.unlock_refusal(),
            Some(UnlockRefusal::NotEnoughMemory(_))
        ));
    })
    .await;
}

#[tokio::test]
async fn a_wrong_password_through_the_handle_is_the_class_of_a_wrong_password_and_gives_no_token() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        drop((home.opener())().unwrap());
        let path = home.path();

        let refused = refusal_of(
            spawn(&script, move || {
                Profile::open_existing_in(
                    &path,
                    b"not the password",
                    &ProfileEnvironment::for_open(),
                )
            })
            .await
            .err()
            .expect("a wrong password is refused"),
        );

        assert_eq!(
            refused.unlock_refusal(),
            Some(UnlockRefusal::WrongPasswordOrFactor)
        );
        assert!(refused.try_anyway().is_none());
    })
    .await;
}
