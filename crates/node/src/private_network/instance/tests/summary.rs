// SPDX-License-Identifier: AGPL-3.0-only
//! The summary line of the objects that a private network serves.

use super::*;
use crate::objects::test_support::server_with_a_refusal;

#[tokio::test]
async fn a_running_instance_writes_the_refusals_of_its_objects() {
    let mut place = Place::new();
    let mut instance = member(&mut place, 7, &[]);
    let server = server_with_a_refusal().await;
    instance.plane.objects().serve_from(server);
    let capture = Capture::default();
    // The test runs on one thread, so the guard covers the awaits.
    let guard = tracing::subscriber::set_default(subscriber(capture.clone(), Some("info")));
    let written = async {
        while !capture.text().contains("over_limit=1") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let searched = async {
        tokio::select! {
            _ = instance.run() => false,
            () = written => true,
        }
    };
    let found = tokio::time::timeout(Duration::from_secs(10), searched).await;
    drop(guard);
    assert_eq!(found.ok(), Some(true), "{}", capture.text());
}
