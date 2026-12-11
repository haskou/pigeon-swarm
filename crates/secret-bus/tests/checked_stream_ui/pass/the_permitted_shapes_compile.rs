// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the compile-fail cases: the permitted shapes compile. A
//! checked stream comes from `open_checked_stream`, `run_on_bus` spends it and
//! hands the operation a `Bus`, whose calls are `call` and `call_first`; the
//! error of the bus converts into the failure type of the caller.
use std::collections::HashMap;
use std::ffi::OsString;

use pigeon_secret_bus::{
    Bus, BusEnvironment, BusError, CheckedBusStream, FirstCall, open_checked_stream, run_on_bus,
};

/// The failure type of a caller of the bus.
struct Failure;

impl From<BusError> for Failure {
    fn from(_: BusError) -> Self {
        Self
    }
}

fn opens(environment: &BusEnvironment) -> Result<CheckedBusStream, BusError> {
    open_checked_stream(environment)
}

fn runs(stream: CheckedBusStream) -> Result<usize, Failure> {
    run_on_bus(stream, |bus: Bus| async move {
        let attributes = HashMap::from([("attribute", "value")]);
        let _alias = bus.call_first(FirstCall::DefaultAlias).await?;
        let _search = bus
            .call_first(FirstCall::ServiceSearch(&attributes))
            .await?;
        let _reply = bus
            .call(
                "/org/freedesktop/secrets",
                "org.freedesktop.Secret.Service",
                "SearchItems",
                &attributes,
            )
            .await?;
        Ok(1)
    })
}

/// trybuild runs a pass case: `main` only names the shapes, it opens no socket
/// and asks no bus.
fn main() {
    let _environment = BusEnvironment::at(Some(OsString::from("unix:path=/nonexistent")), None);
    let _of_process: fn() -> BusEnvironment = BusEnvironment::of_process;
    let _opens: fn(&BusEnvironment) -> Result<CheckedBusStream, BusError> = opens;
    let _runs: fn(CheckedBusStream) -> Result<usize, Failure> = runs;
}
