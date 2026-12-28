// SPDX-License-Identifier: AGPL-3.0-only
//! What a read shows of the writes beside it: everything of a write that answered, also while
//! another command waits for a node, and nothing of one that waits behind that command.

use std::pin::pin;

use super::{
    super::{
        fixture::{start, until, within},
        net::Script,
    },
    bob_id, card_of_four_nodes, home_with_bob, in_time, still_runs,
};
use crate::handle::{Handle, LocalContactName, RetentionSetting};

fn name(text: &str) -> LocalContactName {
    LocalContactName::new(text).unwrap()
}

/// What the three reads show: the local name of Bob, whether strangers are refused, and the
/// retention.
async fn shown(handle: &Handle) -> (Option<String>, bool, Option<RetentionSetting>) {
    let name = in_time(handle.contact_local_name(&bob_id())).await.unwrap();
    (
        name.map(|name| name.as_str().to_owned()),
        in_time(handle.refuses_strangers()).await.unwrap(),
        in_time(handle.history_retention()).await.unwrap(),
    )
}

#[tokio::test]
async fn a_read_after_the_answer_of_a_write_shows_it_also_while_an_operation_waits_for_its_node() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        let retention = RetentionSetting::new(1_000).unwrap();
        assert_eq!(shown(&handle).await, (None, false, None));

        handle
            .set_contact_local_name(&bob_id(), name("Mum"))
            .await
            .unwrap();
        assert_eq!(shown(&handle).await, (Some("Mum".to_owned()), false, None));
        handle.set_refuse_strangers(true).await.unwrap();
        assert_eq!(shown(&handle).await, (Some("Mum".to_owned()), true, None));
        handle.set_history_retention(Some(retention)).await.unwrap();
        let all = (Some("Mum".to_owned()), true, Some(retention));
        assert_eq!(shown(&handle).await, all);

        script.hold_directory();
        let mut confirm =
            pin!(handle.confirm_senders(&crate::NetworkId::public(), &card_of_four_nodes()));
        until(|| Script::count(&script.directory_connects) == 1).await;
        assert_eq!(shown(&handle).await, all, "beside the confirm");
        assert!(still_runs(&mut confirm).await);
    })
    .await;
}

#[tokio::test]
async fn two_writes_behind_a_held_operation_run_in_order_and_a_read_before_them_shows_the_old_state()
 {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        let set = |text| handle.set_contact_local_name(&bob_id(), name(text));
        set("before").await.unwrap();
        script.hold_directory();
        let mut confirm =
            pin!(handle.confirm_senders(&crate::NetworkId::public(), &card_of_four_nodes()));
        until(|| Script::count(&script.directory_connects) == 1).await;

        let mut first = pin!(set("first"));
        let mut second = pin!(handle.set_refuse_strangers(true));
        assert_eq!(
            shown(&handle).await,
            (Some("before".to_owned()), false, None)
        );
        assert!(still_runs(&mut first).await && still_runs(&mut second).await);
        assert!(still_runs(&mut confirm).await);

        script.directory_gate.open();
        assert!(confirm.await.is_err(), "no node serves the records of Bob");
        second.await.unwrap();
        assert!(
            !still_runs(&mut first).await,
            "the first ran before the second"
        );
        assert_eq!(shown(&handle).await, (Some("first".to_owned()), true, None));
    })
    .await;
}
