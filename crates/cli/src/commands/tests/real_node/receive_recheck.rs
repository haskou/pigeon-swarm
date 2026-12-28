// SPDX-License-Identifier: AGPL-3.0-only
//! `receive` against a real `pigeon-node` drives the re-check of the own device
//! list for as long as it runs (ADR 0027 open point O1, residual R2). The
//! account has a second device that the first one never observed, and `receive`
//! asks for no sender, so nothing but the re-check can fetch the own list during
//! the wait: the notice of the second device shows that a check ran. The clocks
//! are the real ones and the wait is far under the shortest interval (15
//! minutes) and under one tick of the loop (10 s, `RECHECK_TICK`), so only the
//! check at the start can have raised it. Every wait of this file is under a
//! deadline of 30 s. The test starts the node, so a generated mutant scope runs
//! it only when its packages lie outside the node closure (that stage keeps the
//! prebuilt node; inside the closure it removes it); its bound is the slow
//! timeout of nextest and, in a mutant pass, the mutant timeout.

use std::{net::TcpListener, sync::Arc, time::Duration};

use pigeon_platform::clock::SystemClock;
use pigeon_sdk::{Messenger, Profile};

use super::super::{receive, recheck::while_unlocked};
use super::*;
use crate::args::DialArgs;
use crate::{
    args::{NetworkIdBytes, ReceiveArgs},
    input::read_input,
    notice_support::{Fixture, PASSWORD, account_with_a_second_device, connector, type_node},
    notices::NoticeReporter,
};

/// How long `receive` waits for a message: a margin for the connect, the fetch
/// and the observation of one check on a loaded machine, and less than one tick
/// of the re-check.
const RECEIVE_TIMEOUT_SECS: u64 = 8;

/// The longest the whole command may take before the test calls it hung: the
/// wait above, the inbox and the end of the re-check.
const COMMAND_DEADLINE: Duration = Duration::from_secs(30);

fn receiving(node: String, profile: std::path::PathBuf) -> ReceiveArgs {
    let card_out = profile.with_extension("card");
    ReceiveArgs {
        dial: DialArgs::default(),
        profile: ProfileArgs {
            profile,
            password_file: None,
        },
        node: vec![node],
        network: NetworkIdBytes(b"public".to_vec()),
        card_out,
        timeout_secs: RECEIVE_TIMEOUT_SECS,
        expect_stdin: false,
        expect_sender: None,
    }
}

fn open(path: &std::path::Path, seed: &str) -> Profile {
    Profile::open_or_create_in(
        path,
        PASSWORD.as_bytes(),
        seed.as_bytes(),
        &crate::profile::profile_environment(),
    )
    .unwrap()
}

#[test]
fn receive_checks_at_its_start_and_a_silent_node_does_not_stop_it() {
    let fixture = account_with_a_second_device();
    let profile = open(&fixture.first_profile, &fixture.seed);
    let mut notices = NoticeReporter::new(profile.own_device_events().unwrap().unwrap());
    let args = receiving(fixture.address.clone(), fixture.first_profile.clone());
    let input = read_input(&b""[..], false).unwrap();

    let ended = block_on(async {
        tokio::time::timeout(
            COMMAND_DEADLINE,
            Box::pin(receive(&args, &input, &profile, &mut notices)),
        )
        .await
    });

    let outcome = ended.expect("the command ends with its wait, the re-check ends with it");
    assert!(
        outcome.is_err(),
        "no message was sent, so the wait ends at its timeout: {outcome:?}"
    );
    let mut shown = Vec::new();
    notices.report_to(&mut shown).unwrap();
    let shown = String::from_utf8(shown).unwrap();
    assert!(
        shown.contains("a device was added to the account"),
        "the re-check saw the second device: {shown}"
    );

    a_silent_node_does_not_stop_the_work(&profile, &fixture);
}

/// The work of `receive` ends beside a check whose node takes the connection and never answers.
fn a_silent_node_does_not_stop_the_work(profile: &Profile, fixture: &Fixture) {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    silent.set_nonblocking(true).unwrap();
    let peer = fixture.address.rsplit_once("/p2p/").unwrap().1;
    let port = silent.local_addr().unwrap().port();
    let address = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer}");
    type_node(&address);
    let args = receiving(address, fixture.first_profile.clone());

    let ended = block_on(async {
        let messenger = Messenger::new(connector(), profile, Arc::new(SystemClock)).unwrap();
        let work = async {
            // Kept open, unanswered.
            let _connection = loop {
                if let Ok(connection) = silent.accept() {
                    break connection;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            };
            Ok("the work ended")
        };
        tokio::time::timeout(
            Duration::from_secs(RECEIVE_TIMEOUT_SECS),
            Box::pin(while_unlocked(&messenger, &args, work)),
        )
        .await
    });

    let output = ended.expect("the command does not wait for the silent node");
    assert_eq!(output.unwrap(), "the work ended");
}
