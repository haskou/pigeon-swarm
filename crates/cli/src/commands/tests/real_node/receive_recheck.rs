// SPDX-License-Identifier: AGPL-3.0-only
//! `receive` against a real `pigeon-node` drives the re-check of the own device
//! list for as long as it runs (ADR 0027 open point O1, residual R2). The
//! account has a second device that the first one never observed, and `receive`
//! asks for no sender, so nothing but the re-check can fetch the own list during
//! the wait: the notice of the second device shows that a due re-check ran. The
//! profile is opened on a monotonic clock that jumps 50 minutes at every read,
//! longer than the longest interval (45 minutes), so the first read after the
//! start of the re-check finds it due. The loop reads the clock every 10 s
//! (`RECHECK_TICK`), so the wait is a little over that; every wait of this file
//! is under a deadline of 30 s. The test starts the node, so a generated mutant
//! scope runs it only when its packages lie outside the node closure (that stage
//! keeps the prebuilt node; inside the closure it removes it); its bound is the
//! slow timeout of nextest and, in a mutant pass, the mutant timeout.

use std::{sync::Arc, time::Duration};

use pigeon_platform::{clock::SystemClock, monotonic::ManualMonotonicClock};
use pigeon_sdk::Profile;

use super::super::receive;
use super::*;
use crate::{
    args::{NetworkIdBytes, ReceiveArgs},
    input::read_input,
    notice_support::{PASSWORD, account_with_a_second_device},
    notices::NoticeReporter,
};

/// How long `receive` waits for a message: the first tick of the re-check
/// (10 s) plus a margin for the connect, the fetch and the observation of one
/// check on a loaded machine.
const RECEIVE_TIMEOUT_SECS: u64 = 20;

/// The longest the whole command may take before the test calls it hung: the
/// wait above, the inbox and the end of the re-check.
const COMMAND_DEADLINE: Duration = Duration::from_secs(30);

#[test]
fn a_due_re_check_runs_during_receive_and_the_command_ends_with_it() {
    let fixture = account_with_a_second_device();
    let profile = Profile::open_or_create_in(
        &fixture.first_profile,
        PASSWORD.as_bytes(),
        fixture.seed.as_bytes(),
        &crate::profile::profile_environment().with_linking_clocks(
            Arc::new(SystemClock),
            Arc::new(ManualMonotonicClock::stepping(Duration::from_mins(50))),
        ),
    )
    .unwrap();
    let mut notices = NoticeReporter::new(profile.own_device_events().unwrap());
    let args = ReceiveArgs {
        third_party: pigeon_sdk::node_address::ThirdPartyAddresses::PublicOnly,
        profile: ProfileArgs {
            profile: fixture.first_profile.clone(),
            password_file: None,
        },
        node: vec![fixture.address.clone()],
        network: NetworkIdBytes(b"public".to_vec()),
        card_out: fixture.directory.path().join("first.card"),
        timeout_secs: RECEIVE_TIMEOUT_SECS,
        expect_stdin: false,
        expect_sender: None,
    };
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
}
