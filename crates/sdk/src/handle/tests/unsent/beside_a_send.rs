// SPDX-License-Identifier: AGPL-3.0-only
//! A store beside a running send to the same contact changes no row of that send and nothing of
//! its answer.

use pigeon_crypto::hex;

use super::{
    super::{
        fixture::{card_of, network, roles, start, until, within},
        net::Script,
    },
    bob_id, home_with_bob, text,
};
use crate::{handle::HistoryPageSize, profile::devices::own_observation::tests::Scene};

/// What one run of the send left: its rows and its answer, with the ids it drew, the device key Bob
/// drew and the time it read replaced by fixed bytes, so two runs are equal byte for byte when they
/// did the same.
type Left = (Vec<(String, Vec<u8>)>, String);

/// `bytes` with every `old` replaced by `new` of the same length.
fn replaced(mut bytes: Vec<u8>, old: &[u8], new: &[u8]) -> Vec<u8> {
    assert_eq!(old.len(), new.len());
    let mut at = 0;
    while at + old.len() <= bytes.len() {
        if bytes[at..].starts_with(old) {
            bytes[at..at + old.len()].copy_from_slice(new);
            at += old.len();
        } else {
            at += 1;
        }
    }
    bytes
}

/// The bytes of `digits`, lower-case hex.
fn bytes_of(digits: &str) -> Vec<u8> {
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
        .collect()
}

/// Sends one text to Bob at a silent node, with a store beside it when `with_a_store`.
async fn run(with_a_store: bool) -> Left {
    let (home, script) = (home_with_bob(), Script::new());
    let handle = start(&home, &script).await;
    let public = network(b"public");
    let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
    let before = Script::count(&script.directory_connects);
    script.hold_directory();
    let card = card_of(bob_id().as_crypto());
    let send = handle.send(receiver, &card, &public, text("sent"));
    until(|| Script::count(&script.directory_connects) == before + 1).await;

    if with_a_store {
        let stored = handle.store_unsent(&bob_id(), &public, text("beside it"), None);
        stored.await.unwrap();
    }
    script.directory_gate.open();
    let report = send.await.unwrap();
    let page = handle.history_page(&bob_id(), None, HistoryPageSize::default());
    let time_ms = page.await.unwrap().messages()[0].time_ms();
    handle.close().await.unwrap();

    let records = Scene::every_record(&home.reopened().await);
    let unsent = |name: &str| name.starts_with("outbox.u.v1.");
    let count = records.keys().filter(|name| unsent(name)).count();
    assert_eq!(count, usize::from(with_a_store));
    let kept: Vec<&String> = records
        .keys()
        .filter(|name| name.starts_with("outbox.p.v1."))
        .collect();
    assert_eq!(kept.len(), 1, "the text is kept for the one device");
    // After the family: the account, the key hash of the device, its id, the sequence, the copy id.
    let parts: Vec<&str> = kept[0].split('.').collect();
    let (device_key, copy) = (bytes_of(parts[4]), bytes_of(parts[7]));
    let row = *report.history_row().unwrap().as_bytes();
    let drawn: [(&[u8], &[u8]); 5] = [
        (&row, &[1; 16]),
        (&copy, &[2; 16]),
        (&device_key, &[5; 32]),
        (&time_ms.to_be_bytes(), &[3; 8]),
        (&(time_ms / 1000).to_be_bytes(), &[4; 8]),
    ];
    let mut rows: Vec<_> = records
        .into_iter()
        .filter(|(name, _)| {
            (name.starts_with("outbox.") || name.starts_with("history.")) && !unsent(name)
        })
        .map(|(name, value)| {
            let (mut name, mut value) = (name.into_bytes(), value);
            for (old, new) in drawn {
                name = replaced(
                    name,
                    hex::encode(old).as_bytes(),
                    hex::encode(new).as_bytes(),
                );
                value = replaced(value, old, new);
            }
            (String::from_utf8(name).unwrap(), value)
        })
        .collect();
    rows.sort();
    (rows, format!("{:?}", report.devices()))
}

#[tokio::test]
async fn a_store_beside_a_running_send_changes_nothing_of_it() {
    let (rows, answer) = Box::pin(within(run(false))).await;
    let (rows_beside, answer_beside) = Box::pin(within(run(true))).await;

    assert!(rows.len() >= 3, "the row, its pointer and the kept copy");
    assert_eq!(rows_beside, rows);
    assert_eq!(answer_beside, answer);
}
