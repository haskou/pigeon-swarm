// SPDX-License-Identifier: AGPL-3.0-only
//! The unlock budget of the settings file in the worker.
//!
//! The environment of the library has no reader for its budget, so the test
//! pins what the worker is given; the rule for the environments is stated in
//! the doc of `base_environment`.

use pigeon_sdk::{UnlockBudget, new_device_draft::ProfileEnvironment};

use super::{Reach, Worker};
use crate::backend::settings::{LibrarySettings, parse};

#[test]
fn the_worker_keeps_the_unlock_budget_of_the_settings_file_not_the_default() {
    let settings = parse(b"unlock_budget_ms = 1500").expect("the file is valid");
    let budget = LibrarySettings::of(&settings)
        .expect("the library takes it")
        .unlock_budget;
    assert_ne!(budget, UnlockBudget::DEFAULT);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");

    let worker = Worker::new(
        runtime,
        "profile".into(),
        "profile/profile.db".into(),
        None,
        budget,
        ProfileEnvironment::for_open,
        Reach::of_the_product(),
    );

    assert_eq!(worker.unlock_budget, budget);
}
