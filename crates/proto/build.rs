// SPDX-License-Identifier: AGPL-3.0-only
//! Generates the prost types from `proto/*.proto`. Needs `protoc` on the
//! `PATH` (it is in the `./dev` image).

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/mailbox_v1.proto");
    println!("cargo:rerun-if-changed=proto/identity.proto");
    println!("cargo:rerun-if-changed=proto/directory.proto");
    // `RegisterRequest` carries a bearer secret, so its `Debug` is written by hand
    // (`src/mailbox_v1/register.rs`), never derived.
    prost_build::Config::new()
        .skip_debug([".pigeon.mailbox.v1.RegisterRequest"])
        .compile_protos(
            &[
                "proto/mailbox_v1.proto",
                "proto/identity.proto",
                "proto/directory.proto",
            ],
            &["proto/"],
        )?;
    Ok(())
}
