// SPDX-License-Identifier: AGPL-3.0-only
//! The timer rows, and every spelling of the tokio sleep, one plant each: `sdk-clock-shapes.txt`
//! lists one hit per plant, so a spelling that goes silent fails the count.

use std::time::Duration;

pub async fn each_row(at: tokio::time::Instant) {
    tokio::time::sleep(Duration::ZERO).await;
    tokio::time::sleep_until(at).await;
    let _ = tokio::time::timeout(Duration::ZERO, async {}).await;
    let _ = tokio::time::timeout_at(at, async {}).await;
    let _ = tokio::time::interval(Duration::from_secs(1));
    let _ = tokio::time::interval_at(at, Duration::from_secs(1));
    std::thread::sleep(Duration::ZERO);
}

pub async fn each_spelling() {
    {
        use tokio::time::sleep as nap;
        nap(Duration::ZERO).await;
    }
    {
        use tokio::time::*;
        sleep(Duration::ZERO).await;
    }
    {
        let nap = tokio::time::sleep;
        nap(Duration::ZERO).await;
    }
    {
        use tokio::time as t;
        t::sleep(Duration::ZERO).await;
    }
    {
        macro_rules! nap {
            () => {
                tokio::time::sleep(Duration::ZERO)
            };
        }
        nap!().await;
    }
    tokio::select! {
        () = tokio::time::sleep(Duration::ZERO) => {}
    }
    {
        use std::thread::sleep as pause;
        pause(Duration::ZERO);
    }
}
