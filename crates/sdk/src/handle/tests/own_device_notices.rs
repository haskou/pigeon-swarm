// SPDX-License-Identifier: AGPL-3.0-only
//! The own-device notices through the owned handle (ADR 0027 section 2.5; ADR 0028 section 2.9):
//! the list of the pending changes, the answer to one, and the wake that tells the app to list
//! again. The stored notices are the truth: a notices record that the store holds is what the
//! list shows, with no node asked.

use std::{
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use std::collections::BTreeMap;

use pigeon_crypto::{
    clock::Timer as _,
    identity_records::device_list::observation::notice::{
        NoticeAnswerState as CryptoAnswerState, OwnDeviceNoticeKind as CryptoKind,
    },
};
use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock, timer::TokioTimer};

use super::{
    fixture::{runtime, within},
    net::{Net, Script},
    recheck::{PAST_EVERY_INTERVAL, Removal, connections, removal},
};
use crate::{
    AnswerError, NoticeAnswer, NoticeAnswerState, OwnDeviceNoticeKind, Profile,
    error::SdkError,
    handle::{Handle, HandleError, HandleLimits, OwnDeviceChange},
    profile::own_observation::{
        set_before_read_back,
        tests::{
            Scene,
            planted::{PlantedNotice, PlantedSubject, notices_record},
        },
    },
};

const NOTICES_RECORD: &str = "own.device_list_notices.v1";
const ALL_KINDS: [OwnDeviceNoticeKind; 6] = [
    OwnDeviceNoticeKind::DeviceAdded,
    OwnDeviceNoticeKind::DeviceAddedAndRemoved,
    OwnDeviceNoticeKind::SiblingRemoved,
    OwnDeviceNoticeKind::ThisDeviceRemoved,
    OwnDeviceNoticeKind::ThisDeviceDisplaced,
    OwnDeviceNoticeKind::ObservationFull,
];

/// One stored notice to plant: its change, its kind and the state of its answer (1 pending, 2
/// mine, 3 not mine).
struct Planted {
    change: u64,
    kind: OwnDeviceNoticeKind,
    answer: u8,
}

/// The notices record of `planted`: the own key under device id 1 for every notice that names a
/// key and a count of 2 for the aggregate.
fn record_of(scene: &Scene, planted: &[Planted]) -> Vec<u8> {
    let own = scene.own_key().serialize();
    let planted: Vec<PlantedNotice> = planted
        .iter()
        .map(|notice| PlantedNotice {
            change: notice.change,
            kind: crypto_kind(notice.kind),
            answer: CryptoAnswerState::from_byte(notice.answer).unwrap(),
            subject: match notice.kind {
                OwnDeviceNoticeKind::ObservationFull => PlantedSubject::Nothing,
                OwnDeviceNoticeKind::DeviceAddedAndRemoved => PlantedSubject::Count(2),
                _ => PlantedSubject::Key {
                    device_id: 1,
                    key: own,
                },
            },
        })
        .collect();
    notices_record(&planted)
}

/// The kind as the store holds it.
const fn crypto_kind(kind: OwnDeviceNoticeKind) -> CryptoKind {
    match kind {
        OwnDeviceNoticeKind::DeviceAdded => CryptoKind::DeviceAdded,
        OwnDeviceNoticeKind::DeviceAddedAndRemoved => CryptoKind::DeviceAddedAndRemoved,
        OwnDeviceNoticeKind::SiblingRemoved => CryptoKind::SiblingRemoved,
        OwnDeviceNoticeKind::ThisDeviceRemoved => CryptoKind::ThisDeviceRemoved,
        OwnDeviceNoticeKind::ThisDeviceDisplaced => CryptoKind::ThisDeviceDisplaced,
        OwnDeviceNoticeKind::ObservationFull => CryptoKind::ObservationFull,
    }
}

/// A profile on disk with `planted` as its notices, closed, with the opener that the handle uses.
fn stored_with(planted: &[Planted]) -> Removal {
    let scene = Scene::new();
    scene.baseline();
    scene.damage(NOTICES_RECORD, &record_of(&scene, planted));
    Removal::serving(scene, Vec::new())
}

/// A handle over a profile that holds `planted`; the profile file lives as long as the `Removal`.
async fn handle_with(planted: &[Planted]) -> (Handle, Arc<Script>, Removal) {
    let removal = stored_with(planted);
    let script = Script::new();
    (handle_at(&removal, &script).await, script, removal)
}

fn pending(change: u64, kind: OwnDeviceNoticeKind) -> Planted {
    Planted {
        change,
        kind,
        answer: 1,
    }
}

fn kinds(changes: &[OwnDeviceChange]) -> Vec<Vec<OwnDeviceNoticeKind>> {
    changes
        .iter()
        .map(|change| {
            change
                .notices()
                .iter()
                .map(|notice| notice.notice().kind())
                .collect()
        })
        .collect()
}

/// Whether `wake` has nothing unseen: it does not complete within a short while of the paused or
/// the real clock.
async fn is_quiet(wake: &mut crate::handle::OwnDeviceNoticeWake) -> bool {
    tokio::select! {
        biased;
        _ = wake.next() => false,
        () = TokioTimer.sleep(Duration::from_millis(50)) => true,
    }
}

#[tokio::test]
async fn the_six_kinds_are_listed_after_the_open_with_no_node_dialled() {
    within(async {
        let planted: Vec<Planted> = ALL_KINDS
            .iter()
            .zip(1..)
            .map(|(kind, change)| pending(change, *kind))
            .collect();
        let (handle, script, _removal) = handle_with(&planted).await;

        let changes = handle.own_device_notices().await.unwrap();

        assert_eq!(
            kinds(&changes),
            ALL_KINDS.iter().map(|kind| vec![*kind]).collect::<Vec<_>>()
        );
        assert_eq!(connections(&script), [0, 0, 0], "the list asked no node");
        let aggregate = &changes[1].notices()[0];
        assert_eq!(aggregate.removed_count(), Some(2));
        assert_eq!(aggregate.notice().key(), None);
        assert_eq!(changes[5].notices()[0].notice().key(), None);
        assert!(
            changes
                .iter()
                .all(|change| change.notices()[0].answer() == NoticeAnswerState::Pending)
        );
    })
    .await;
}

#[tokio::test]
async fn a_change_lists_all_its_notices_together() {
    within(async {
        // Change 1 holds the first and the third notice, change 2 the second.
        let (handle, _script, _removal) = handle_with(&[
            pending(1, OwnDeviceNoticeKind::DeviceAdded),
            pending(2, OwnDeviceNoticeKind::SiblingRemoved),
            pending(1, OwnDeviceNoticeKind::ThisDeviceDisplaced),
        ])
        .await;

        let changes = handle.own_device_notices().await.unwrap();

        assert_eq!(
            kinds(&changes),
            vec![
                vec![
                    OwnDeviceNoticeKind::DeviceAdded,
                    OwnDeviceNoticeKind::ThisDeviceDisplaced
                ],
                vec![OwnDeviceNoticeKind::SiblingRemoved],
            ]
        );
        assert!(changes[0].id() < changes[1].id(), "ascending change id");
    })
    .await;
}

#[tokio::test]
async fn an_answered_change_leaves_the_list_and_one_answer_is_one_wake() {
    within(async {
        let (handle, _script, _removal) = handle_with(&[
            pending(1, OwnDeviceNoticeKind::DeviceAdded),
            pending(2, OwnDeviceNoticeKind::SiblingRemoved),
        ])
        .await;
        let mut wake = handle.own_device_notice_wake();
        assert!(wake.next().await.is_some(), "a new wake is ready at once");
        assert!(is_quiet(&mut wake).await);
        let changes = handle.own_device_notices().await.unwrap();

        handle
            .answer_own_device_change(changes[0].id(), NoticeAnswer::NotMine)
            .await
            .unwrap();

        assert!(wake.next().await.is_some(), "the answer woke the app");
        assert!(is_quiet(&mut wake).await, "one answer is one wake");
        let left = handle.own_device_notices().await.unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].id(), changes[1].id());
    })
    .await;
}

#[tokio::test]
async fn an_answered_change_is_a_typed_error_the_second_time_and_the_first_answer_stands() {
    within(async {
        let (handle, _script, _removal) =
            handle_with(&[pending(1, OwnDeviceNoticeKind::DeviceAdded)]).await;
        let id = handle.own_device_notices().await.unwrap()[0].id();
        handle
            .answer_own_device_change(id, NoticeAnswer::Mine)
            .await
            .unwrap();

        let again = handle
            .answer_own_device_change(id, NoticeAnswer::NotMine)
            .await;

        assert!(matches!(
            again,
            Err(HandleError::OwnDeviceAnswer(AnswerError::AlreadyAnswered))
        ));
        assert_eq!(handle.own_device_notices().await.unwrap(), Vec::new());
    })
    .await;
}

#[tokio::test]
async fn the_id_of_another_handle_is_an_unknown_change() {
    within(async {
        let planted = [pending(1, OwnDeviceNoticeKind::DeviceAdded)];
        let (first, _, _first_file) = handle_with(&planted).await;
        let (second, _, _second_file) = handle_with(&planted).await;
        let id_of_first = first.own_device_notices().await.unwrap()[0].id();

        let refused = second
            .answer_own_device_change(id_of_first, NoticeAnswer::Mine)
            .await;

        assert!(matches!(
            refused,
            Err(HandleError::OwnDeviceAnswer(AnswerError::UnknownChange))
        ));
        assert_eq!(
            second.own_device_notices().await.unwrap().len(),
            1,
            "the same change number in the other handle stays pending"
        );
    })
    .await;
}

/// Every record of the profile at `removal`, by name.
fn records(removal: &Removal) -> BTreeMap<String, Vec<u8>> {
    Scene::every_record(&removal.opener(&ManualMonotonicClock::stopped())().unwrap())
}

async fn handle_at(removal: &Removal, script: &Arc<Script>) -> Handle {
    Handle::spawn_on(
        runtime(),
        HandleLimits::default(),
        Arc::new(SystemClock),
        Net(Arc::clone(script)),
        removal.opener(&ManualMonotonicClock::stopped()),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn mine_and_not_mine_write_only_the_notices_record_and_ask_no_node() {
    within(async {
        for answer in [NoticeAnswer::Mine, NoticeAnswer::NotMine] {
            let removal = stored_with(&[pending(1, OwnDeviceNoticeKind::ThisDeviceRemoved)]);
            let before = records(&removal);
            assert_eq!(before, records(&removal), "premise: opening writes nothing");
            let script = Script::new();
            let handle = handle_at(&removal, &script).await;
            let id = handle.own_device_notices().await.unwrap()[0].id();

            handle.answer_own_device_change(id, answer).await.unwrap();
            handle.close().await.unwrap();

            let after = records(&removal);
            let changed: Vec<&String> = after
                .iter()
                .filter(|(name, value)| before.get(*name) != Some(*value))
                .map(|(name, _)| name)
                .collect();
            assert_eq!(changed, [&NOTICES_RECORD.to_owned()], "{answer:?}");
            assert_eq!(after.len(), before.len(), "no record was added or removed");
            assert_eq!(connections(&script), [0, 0, 0], "{answer:?}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_close_before_the_answer_leaves_the_notice_pending_after_the_reopen() {
    within(async {
        let removal = stored_with(&[pending(1, OwnDeviceNoticeKind::DeviceAdded)]);
        let script = Script::new();
        let first = handle_at(&removal, &script).await;
        assert_eq!(first.own_device_notices().await.unwrap().len(), 1);
        first.close().await.unwrap();

        let second = handle_at(&removal, &script).await;

        let again = second.own_device_notices().await.unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].notices()[0].answer(), NoticeAnswerState::Pending);
    })
    .await;
}

#[tokio::test]
async fn a_notices_record_that_does_not_decode_is_an_error_not_an_empty_list() {
    within(async {
        let scene = Scene::new();
        scene.baseline();
        let mut record = record_of(&scene, &[pending(1, OwnDeviceNoticeKind::DeviceAdded)]);
        // The layout holds, the key does not: its bit 255 is set.
        let last = record.len() - 1;
        record[last] |= 0x80;
        scene.damage(NOTICES_RECORD, &record);
        let removal = Removal::serving(scene, Vec::new());
        let handle = handle_at(&removal, &Script::new()).await;

        for _ in 0..2 {
            assert!(matches!(
                handle.own_device_notices().await,
                Err(HandleError::Sdk(SdkError::OwnRecordInvalid(_)))
            ));
        }
    })
    .await;
}

#[tokio::test]
async fn an_answer_on_a_record_that_does_not_decode_is_the_sdk_error_and_writes_nothing() {
    within(async {
        let scene = Scene::new();
        scene.baseline();
        let mut not_canonical = scene.own_key().serialize();
        not_canonical[32] |= 0x80;
        // Change 1 is pending with a good key, so the list is read; change 2 is answered and its
        // key is not canonical, which only a read of the whole record meets.
        let notice = |change, answer, key| PlantedNotice {
            change,
            kind: CryptoKind::DeviceAdded,
            answer,
            subject: PlantedSubject::Key { device_id: 2, key },
        };
        scene.damage(
            NOTICES_RECORD,
            &notices_record(&[
                notice(1, CryptoAnswerState::Pending, scene.own_key().serialize()),
                notice(2, CryptoAnswerState::Mine, not_canonical),
            ]),
        );
        let removal = Removal::serving(scene, Vec::new());
        let before = records(&removal);
        let script = Script::new();
        let handle = handle_at(&removal, &script).await;
        let changes = handle.own_device_notices().await.unwrap();
        assert_eq!(changes.len(), 1, "premise: the pending change lists");

        let answered = handle
            .answer_own_device_change(changes[0].id(), NoticeAnswer::Mine)
            .await;

        assert!(matches!(
            answered,
            Err(HandleError::Sdk(SdkError::OwnRecordInvalid(_)))
        ));
        handle.close().await.unwrap();
        assert_eq!(records(&removal), before, "nothing was written");
    })
    .await;
}

#[tokio::test]
async fn the_wake_ends_with_the_owner_thread_and_does_not_keep_it_alive() {
    within(async {
        let (handle, _script, _removal) =
            handle_with(&[pending(1, OwnDeviceNoticeKind::DeviceAdded)]).await;
        let mut wake = handle.own_device_notice_wake();
        assert!(wake.next().await.is_some(), "born ready");

        handle.close().await.unwrap();

        assert_eq!(
            wake.next().await,
            None,
            "the owner thread ended and dropped the profile that holds the sending end"
        );
        assert_eq!(wake.next().await, None);
    })
    .await;
}

#[tokio::test]
async fn a_new_wake_is_ready_at_once_and_a_wake_after_it_is_quiet() {
    within(async {
        let (handle, _script, _removal) =
            handle_with(&[pending(1, OwnDeviceNoticeKind::DeviceAdded)]).await;
        let mut first = handle.own_device_notice_wake();
        assert!(first.next().await.is_some());
        assert!(is_quiet(&mut first).await);

        let mut second = handle.own_device_notice_wake();

        assert!(second.next().await.is_some(), "born ready");
        assert!(is_quiet(&mut second).await);
        assert!(
            is_quiet(&mut first).await,
            "another wake does not disturb the first"
        );
    })
    .await;
}

#[tokio::test]
async fn several_changes_before_a_read_are_one_wake() {
    within(async {
        let (handle, _script, _removal) = handle_with(&[
            pending(1, OwnDeviceNoticeKind::DeviceAdded),
            pending(2, OwnDeviceNoticeKind::SiblingRemoved),
            pending(3, OwnDeviceNoticeKind::ThisDeviceDisplaced),
        ])
        .await;
        let mut wake = handle.own_device_notice_wake();
        assert!(wake.next().await.is_some());
        for change in handle.own_device_notices().await.unwrap() {
            handle
                .answer_own_device_change(change.id(), NoticeAnswer::Mine)
                .await
                .unwrap();
        }

        assert!(wake.next().await.is_some());
        assert!(
            is_quiet(&mut wake).await,
            "three answers before a read are one wake"
        );
    })
    .await;
}

#[tokio::test]
async fn a_removal_while_the_handle_is_open_wakes_the_app_and_is_listed() {
    within(async {
        let (removal, script, monotonic) =
            (removal(), Script::new(), ManualMonotonicClock::stopped());
        let (handle, _receiver) = removal.running(&script, &monotonic).await;
        let mut wake = handle.own_device_notice_wake();
        assert!(wake.next().await.is_some(), "born ready");
        assert!(is_quiet(&mut wake).await);
        assert_eq!(handle.own_device_notices().await.unwrap(), Vec::new());

        monotonic.advance(PAST_EVERY_INTERVAL);

        assert!(
            within(wake.next()).await.is_some(),
            "the commit woke the app"
        );
        let changes = handle.own_device_notices().await.unwrap();
        assert!(
            kinds(&changes)
                .iter()
                .flatten()
                .any(|kind| *kind == OwnDeviceNoticeKind::ThisDeviceRemoved)
        );
    })
    .await;
}

#[tokio::test]
async fn the_handle_keeps_no_event_queue() {
    within(async {
        let (removal, script, monotonic) =
            (removal(), Script::new(), ManualMonotonicClock::stopped());
        let reads = Arc::new(AtomicU32::new(0));
        let (handle, _receiver) = removal
            .running_with(&script, counting_opener(&removal, &monotonic, &reads))
            .await;
        let mut wake = handle.own_device_notice_wake();
        assert!(wake.next().await.is_some(), "born ready");

        monotonic.advance(PAST_EVERY_INTERVAL);

        assert!(within(wake.next()).await.is_some(), "a raise happened");
        assert_eq!(
            reads.load(Ordering::SeqCst),
            0,
            "the handle takes no stream, so a raise reads nothing back and queues nothing"
        );
    })
    .await;
}

/// The opener of `removal` that arms, on the owner thread, a hook counting every read-back of a
/// raise: a read-back happens only for a profile whose event stream was taken.
fn counting_opener(
    removal: &Removal,
    monotonic: &ManualMonotonicClock,
    reads: &Arc<AtomicU32>,
) -> impl FnOnce() -> Result<Profile, crate::ProfileError> + Send + 'static {
    let (open, reads) = (removal.opener(monotonic), Arc::clone(reads));
    move || {
        let armed = set_before_read_back(move || {
            reads.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        // The hook belongs to the owner thread for as long as it runs.
        std::mem::forget(armed);
        open()
    }
}

#[tokio::test]
async fn the_wake_comes_during_a_receive_that_waits() {
    within(async {
        let (removal, script, monotonic) =
            (removal(), Script::new(), ManualMonotonicClock::stopped());
        let (handle, receiver) = removal.running(&script, &monotonic).await;
        let mut wake = handle.own_device_notice_wake();
        assert!(wake.next().await.is_some());
        script.hold_fetches();
        monotonic.advance(PAST_EVERY_INTERVAL);
        let mut poll = pin!(handle.poll(receiver));

        tokio::select! {
            biased;
            _ = &mut poll => panic!("the poll is still at its read"),
            woken = within(wake.next()) => assert!(woken.is_some(), "the wake came while the poll waited"),
        }

        within(handle.close()).await.unwrap();
        assert!(matches!(poll.await, Err(HandleError::Closed)));
    })
    .await;
}

#[tokio::test]
async fn a_removed_device_still_lists_and_answers_and_sends_nothing_more() {
    within(async {
        let (removal, script, monotonic) =
            (removal(), Script::new(), ManualMonotonicClock::stopped());
        let (handle, receiver) = removal.running(&script, &monotonic).await;
        let mut wake = handle.own_device_notice_wake();
        assert!(wake.next().await.is_some());
        monotonic.advance(PAST_EVERY_INTERVAL);
        within(wake.next()).await.unwrap();
        let changes = handle.own_device_notices().await.unwrap();
        let removed = changes
            .iter()
            .find(|change| {
                change
                    .notices()
                    .iter()
                    .any(|notice| notice.notice().kind() == OwnDeviceNoticeKind::ThisDeviceRemoved)
            })
            .expect("the removal is listed");

        handle
            .answer_own_device_change(removed.id(), NoticeAnswer::NotMine)
            .await
            .unwrap();

        let (card, public) = (removal.card(), super::fixture::network(b"public"));
        let asked = connections(&script);
        let sent = handle
            .send(
                receiver,
                &card,
                &public,
                crate::handle::OutgoingText::new(b"hello".to_vec()).unwrap(),
            )
            .await;
        assert!(matches!(
            sent,
            Err(HandleError::Sdk(SdkError::OwnDeviceRemoved))
        ));
        assert_eq!(connections(&script), asked, "the refusal asked no node");
        assert!(
            handle
                .own_device_notices()
                .await
                .unwrap()
                .iter()
                .all(|change| change.id() != removed.id())
        );
    })
    .await;
}
