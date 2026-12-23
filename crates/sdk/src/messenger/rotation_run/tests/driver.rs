// SPDX-License-Identifier: AGPL-3.0-only
//! The trigger of the rotation (spec section 4.5.7, "When the rotation runs": at
//! the open and while the app stays open; row W3): a driver that runs while the
//! profile is unlocked, like `OwnListRecheck::run`. It calls the run once when
//! it starts, which is the call at the open, and again every tick until its
//! stop future completes, so a round whose deadline passes while the app is
//! open is rotated with no further call. The clock of the profile is moved by
//! hand while the driver runs. The tokio clock is paused (`start_paused`): a
//! sleep ends only when the runtime has nothing else to do, which moves the
//! clock to the next timer, so every tick of the driver that falls inside a
//! window runs before the window ends, whatever the load of the host, and a
//! deadline that expires means the driver did not do the work.

use crate::identifiers::NetworkId as SdkNetworkId;
use std::time::Duration;

use pigeon_crypto::clock::{Timer, timeout};
use pigeon_platform::timer::TokioTimer;
use tokio::sync::Notify;

use super::{
    AFTER_EVERY_DEADLINE, BEFORE_EVERY_DEADLINE, SEED_B, due_scene,
    mesh::Mesh,
    outcomes,
    queue::Queue,
    scene::{Scene, two_node_roles},
};
use crate::messenger::{Messenger, RoundOutcome};

/// The tick of the loop in a test (virtual time: the tokio clock is paused).
pub(super) const TEST_TICK: Duration = Duration::from_millis(5);

/// The longest a test waits for the loop in virtual time: a failing test ends, it never hangs.
pub(super) const DEADLINE: Duration = Duration::from_secs(3);

/// How long after the script ended the driver may still run before the test
/// says it did not stop.
const END_WITHIN: Duration = Duration::from_secs(2);

/// A scene with one accepted correspondent and a revoked sibling, whose round
/// is not due yet.
fn scene_with_a_round_that_is_not_due() -> Scene {
    let mut scene = Scene::new(b"public", &[(SEED_B, 1)]);
    scene.revoke_a_sibling();
    scene
}

/// Runs the driver with `tick` while `script` plays: the script moves the clock
/// and reads the mesh, and the driver stops when it ends. Returns what the
/// script returned.
pub(super) async fn driven<T>(
    scene: &Scene,
    tick: Duration,
    script: impl AsyncFnOnce(&Scene) -> T,
) -> T {
    driven_on(scene, &scene.messenger(), tick, script).await
}

/// [`driven`] on the open `messenger`, for a test that reads its status.
async fn driven_on<T>(
    scene: &Scene,
    messenger: &Messenger<'_, Mesh>,
    tick: Duration,
    script: impl AsyncFnOnce(&Scene) -> T,
) -> T {
    let queue = Queue::default().logging_into(scene.mesh.clone());
    let roles = two_node_roles();
    let stop = Notify::new();
    let network = SdkNetworkId::from_proto(scene.network.clone());
    let driver =
        messenger.run_rotations_while_unlocked(&network, &roles, &queue, tick, stop.notified());
    let play = async {
        let result = script(scene).await;
        stop.notify_one();
        result
    };
    // The driver must end when the script ends and stop completes: a driver that
    // sleeps through its tick or ignores stop would hang here, so the wait is
    // bounded and a hang is a failed assertion, not a timeout of the runner.
    let ended = timeout(&TokioTimer, DEADLINE + END_WITHIN, async {
        tokio::join!(driver, play)
    })
    .await;
    assert!(
        ended.is_ok(),
        "the driver did not end when its stop future completed"
    );
    let ((), result) = ended.unwrap();
    result
}

/// Waits until a node accepted `count` registrations, or the deadline; whether
/// it did.
pub(super) async fn registered(scene: &Scene, count: usize) -> bool {
    timeout(&TokioTimer, DEADLINE, async {
        while scene.mesh.registered_versions().len() < count {
            TokioTimer.sleep(TEST_TICK).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test(start_paused = true)]
async fn the_deadline_passes_while_the_driver_runs_and_the_next_version_is_registered_with_no_further_call()
 {
    let scene = scene_with_a_round_that_is_not_due();

    let reached = driven(&scene, TEST_TICK, async |scene| {
        scene.advance(AFTER_EVERY_DEADLINE);
        registered(scene, 1).await
    })
    .await;

    assert!(reached, "no registration came within {DEADLINE:?}");
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
    assert_eq!(scene.due_rounds(), Vec::new(), "the round completed");
}

#[tokio::test(start_paused = true)]
async fn the_driver_registers_nothing_before_the_deadline_and_the_version_once_it_passed() {
    let scene = scene_with_a_round_that_is_not_due();

    let (early, reached) = driven(&scene, TEST_TICK, async |scene| {
        scene.advance(BEFORE_EVERY_DEADLINE);
        TokioTimer.sleep(TEST_TICK * 10).await;
        let early = scene.mesh.registered_versions();
        scene.advance(AFTER_EVERY_DEADLINE);
        (early, registered(scene, 1).await)
    })
    .await;

    assert_eq!(early, Vec::<u64>::new(), "ten ticks before the deadline");
    assert!(reached, "no registration came after the deadline");
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

#[tokio::test(start_paused = true)]
async fn the_driver_runs_once_when_it_starts_without_waiting_for_a_tick() {
    // The deadline has passed already and the tick is an hour: only the call at
    // the open can rotate within the wait.
    let scene = scene_with_a_round_that_is_not_due();
    scene.advance(AFTER_EVERY_DEADLINE);

    let reached = driven(&scene, Duration::from_hours(1), async |scene| {
        registered(scene, 1).await
    })
    .await;

    assert!(reached, "the call at the open did not rotate the due round");
    assert_eq!(scene.mesh.registered_versions(), vec![2]);
}

#[tokio::test(start_paused = true)]
async fn the_driver_ends_when_the_stop_future_completes_and_runs_nothing_after() {
    let mut scene = scene_with_a_round_that_is_not_due();
    scene.advance(AFTER_EVERY_DEADLINE);
    let reached = driven(&scene, TEST_TICK, async |scene| registered(scene, 1).await).await;
    assert!(reached, "the driver rotated while it ran");

    // The driver has ended (it was awaited to the end above). A new round whose
    // deadline passes now meets no driver: the profile is locked.
    scene.revoke_a_sibling();
    scene.advance(AFTER_EVERY_DEADLINE);
    TokioTimer.sleep(TEST_TICK * 10).await;

    assert_eq!(
        scene.mesh.registered_versions(),
        vec![2],
        "a locked profile runs no rotation"
    );
    assert_eq!(scene.due_rounds(), vec![scene.network.clone()]);
}

/// The profile locks while a round waits for its registration: nothing runs on, and the next open
/// does not wait for the end of the wait. It sends the version that is stored.
#[tokio::test(start_paused = true)]
async fn the_driver_that_stops_while_a_round_waits_dials_no_more_and_the_next_open_registers_the_stored_version()
 {
    let scene = due_scene();
    scene.mesh.take_class_u_down();
    let messenger = scene.messenger();

    let waiting = driven_on(&scene, &messenger, TEST_TICK, async |scene| {
        TokioTimer.sleep(TEST_TICK * 10).await;
        assert_eq!(scene.mesh.own_connections().len(), 1, "one dial, ten ticks");
        messenger.rotation_status().len()
    })
    .await;

    assert_eq!(waiting, 1, "the round waits when the driver stops");
    scene.advance(Duration::from_mins(16));
    TokioTimer.sleep(TEST_TICK * 10).await;
    assert_eq!(
        scene.mesh.own_connections().len(),
        1,
        "the wait is over and nothing dials"
    );
    drop(messenger);
    scene.mesh.bring_class_u_up();
    let next_open = scene.run().await;
    assert_eq!(outcomes(&next_open), vec![RoundOutcome::Completed]);
    assert_eq!(scene.mesh.registered_versions(), vec![2], "no further key");
}
