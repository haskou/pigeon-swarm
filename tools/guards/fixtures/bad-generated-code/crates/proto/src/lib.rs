// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the three files the row of `pigeon-proto` approves.
mod mailbox_generated {
    include!(concat!(env!("OUT_DIR"), "/pigeon.mailbox.v1.rs"));
}
mod identity_generated {
    include!(concat!(env!("OUT_DIR"), "/pigeon.identity.v1.rs"));
}
mod directory_generated {
    include!(concat!(env!("OUT_DIR"), "/pigeon.directory.v0.rs"));
}
mod extra_generated {
    include!(concat!(env!("OUT_DIR"), "/gen.rs"));
}
