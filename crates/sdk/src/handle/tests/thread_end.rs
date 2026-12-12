// SPDX-License-Identifier: AGPL-3.0-only
//! The end of the owner thread is signalled after the thread was joined, so `close` and the wait of
//! `within` mean that the operating system thread is gone, and its thread-local destructors have
//! run (the destructors of `OpenSSL` under `SQLCipher` among them).

use std::{
    cell::RefCell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    task::{Context, Waker},
};

use pigeon_platform::clock::SystemClock;

use super::{
    fixture::{Ending, Home, PATIENCE, runtime, track, within},
    net::{Net, Script},
};
use crate::handle::{Handle, HandleLimits};

/// A thread-local of the owner thread whose destructor stops until the test releases it, as the
/// destructors that run after the body of the thread do.
struct Probe {
    started: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    finished: Arc<AtomicBool>,
}

impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.started.send(());
        let _ = self.release.recv_timeout(PATIENCE);
        self.finished.store(true, Ordering::SeqCst);
    }
}

thread_local! {
    static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
}

/// The test side of a [`Probe`].
struct Control {
    started: mpsc::Receiver<()>,
    release: mpsc::Sender<()>,
    finished: Arc<AtomicBool>,
}

/// A handle whose owner thread holds a [`Probe`], and the way to steer the probe.
async fn probed(home: &Home) -> (Handle, Control) {
    let (started_sender, started) = mpsc::channel();
    let (release, release_receiver) = mpsc::channel();
    let finished = Arc::new(AtomicBool::new(false));
    let probe = Probe {
        started: started_sender,
        release: release_receiver,
        finished: Arc::clone(&finished),
    };
    let open = home.opener();
    let handle = Handle::spawn_on(
        runtime(),
        HandleLimits::default(),
        Arc::new(SystemClock),
        Net(Script::new()),
        move || {
            PROBE.set(Some(probe));
            open()
        },
    )
    .await
    .unwrap();
    track(&handle);
    (
        handle,
        Control {
            started,
            release,
            finished,
        },
    )
}

/// Ends the owner thread of a probed handle and checks that `ending` stays pending while the
/// thread runs its destructors, and completes after they ran.
async fn check_end_waits_for_the_join(ending: fn(&Handle) -> Ending) {
    within(async {
        let home = Home::new();
        let (handle, control) = probed(&home).await;
        let mut ending = ending(&handle);
        // The body of the thread returned and the thread now runs its destructors.
        control
            .started
            .recv_timeout(PATIENCE)
            .expect("the owner thread reached its destructors");

        let polled = ending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(
            polled.is_pending(),
            "the end is not signalled while the thread runs"
        );
        assert!(!control.finished.load(Ordering::SeqCst));

        control.release.send(()).unwrap();
        assert!(ending.await.is_ok());
        assert!(
            control.finished.load(Ordering::SeqCst),
            "the destructors ran before the end was signalled"
        );
    })
    .await;
}

#[tokio::test]
async fn the_wait_for_the_end_completes_only_after_the_owner_thread_was_joined() {
    check_end_waits_for_the_join(|handle| {
        handle.shared.request_shutdown();
        Box::pin(handle.shared.wait_ended())
    })
    .await;
}

#[tokio::test]
async fn close_completes_only_after_the_owner_thread_was_joined() {
    check_end_waits_for_the_join(|handle| Box::pin(handle.close())).await;
}
