// SPDX-License-Identifier: AGPL-3.0-only
//! A read of the inbox that takes longer than the program waits for it, at the owned handle: the
//! program drops its receive when the person asks for something, the command gets its turn at once,
//! and the next receive goes on with the same read. So it is with the work that a read sets off, here
//! the prekey step. The gate of the double stands for a slow node.

use std::sync::Arc;

use super::{
    directory_dial::{Open, Time},
    fixture::{Home, card_of, network, roles, start, until, within},
    net::{Gate, OpensAtTheEnd, Script},
};
use crate::{
    SourceRead,
    handle::{Handle, HistoryPageSize, MAX_RECEIVE_WAIT, OutgoingText, ReceiverId},
    identifiers::AccountId,
    messenger::MIN_RECEIVE_POLL_INTERVAL,
};
use pigeon_crypto::mothers;

/// A handle whose receiver has a read out that no call waits for.
async fn with_a_read_out(home: &Home, script: &Arc<Script>) -> (Handle, ReceiverId) {
    let handle = start(home, script).await;
    let receiver = handle
        .publish_inbox(&network(b"public"), &roles())
        .await
        .unwrap();
    script.keep_reads_out();
    let receive = handle.receive(receiver, MAX_RECEIVE_WAIT, MIN_RECEIVE_POLL_INTERVAL);
    until(|| Script::count(&script.fetches) == 1).await;
    drop(receive);
    (handle, receiver)
}

/// What the person does while the read is out.
#[derive(Clone, Copy, Debug)]
enum Asks {
    History,
    Profile,
    Send,
}

async fn asks(handle: &Handle, receiver: ReceiverId, what: Asks) {
    let bob = *mothers::account_keys_b().unwrap().account_id();
    match what {
        Asks::History => {
            let size = HistoryPageSize::new(10).unwrap();
            let page = handle.history_page(&AccountId::from_crypto(bob), None, size);
            page.await.unwrap();
        }
        Asks::Profile => drop(handle.own_profile().await.unwrap()),
        Asks::Send => {
            let text = OutgoingText::new(b"text".to_vec()).unwrap();
            // The node takes nothing, so the send ends with an error; that it ends is the point.
            let sent = handle.send(receiver, &card_of(&bob), &network(b"public"), text);
            drop(sent.await);
        }
    }
}

#[tokio::test]
async fn a_command_gets_its_turn_during_a_read_and_the_read_goes_on_after_it() {
    for what in [Asks::History, Asks::Profile, Asks::Send] {
        within(async {
            let (home, script) = (Home::new(), Script::new());
            let _open = OpensAtTheEnd(&script.fetch_gate);
            let (handle, receiver) = with_a_read_out(&home, &script).await;

            // The gate is closed: a command that waited for the read would never end.
            asks(&handle, receiver, what).await;

            script.fetch_gate.open();
            handle.poll(receiver).await.unwrap();
            assert_eq!(Script::count(&script.fetches), 1, "{what:?}");
            let reads = handle.inbox_reads(receiver).await.unwrap();
            assert_eq!(reads.mailbox(), &SourceRead::Answered, "{what:?}");
        })
        .await;
    }
}

#[tokio::test]
async fn a_close_does_not_wait_for_a_read_that_is_out() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let _open = OpensAtTheEnd(&script.fetch_gate);
        let (handle, _receiver) = with_a_read_out(&home, &script).await;

        handle.close().await.unwrap();

        drop(home.reopened().await);
        assert_eq!(Script::count(&script.fetches), 1);
    })
    .await;
}

/// A handle whose receiver has the batch of its prekey step out, for which no call waits.
async fn with_a_batch_out(home: &Home, script: &Arc<Script>, gate: &Arc<Gate>) -> Open {
    script.serve_names();
    script.names.hold_prekeys(gate);
    let open = Open::with(Time::Runs, home, script, &roles()).await;
    let handle = &open.handle;
    let receive = handle.receive(open.receiver, MAX_RECEIVE_WAIT, MIN_RECEIVE_POLL_INTERVAL);
    until(|| script.names.requests().contains(&"held prekeys")).await;
    drop(receive);
    open
}

#[tokio::test]
async fn a_command_and_a_close_get_their_turn_while_a_request_of_the_prekey_step_is_out() {
    within(async {
        let (home, script, gate) = (Home::new(), Script::new(), Arc::new(Gate::closed()));
        let _open = OpensAtTheEnd(&gate);
        let open = with_a_batch_out(&home, &script, &gate).await;

        // The gate is closed: a command that waited for the step would never end.
        for what in [Asks::History, Asks::Profile, Asks::Send] {
            asks(&open.handle, open.receiver, what).await;
        }
        open.handle.close().await.unwrap();

        assert!(!script.names.requests().contains(&"prekeys"));
    })
    .await;
}
