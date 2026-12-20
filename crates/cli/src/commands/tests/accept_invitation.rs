// SPDX-License-Identifier: AGPL-3.0-only
//! The entry of `accept-invitation` on a profile that was made and never published. What it keeps,
//! refuses and prints with a real invitation is held by `tests/it/profile/accept_invitation.rs`
//! (the whole binary), the input rules by `input/invitation/tests.rs` and the reader of the text
//! by `pigeon-sdk`; this holds only the order inside the entry.

use super::super::{CommandError, accept_invitation};
use crate::{
    args::{AcceptInvitationArgs, NetworkIdBytes, ProfileArgs},
    input::invitation::Source,
    notice_support,
};

#[test]
fn a_network_id_that_is_empty_is_refused_before_the_input_is_read() {
    let (directory, profile) = notice_support::unpublished_profile();
    let args = AcceptInvitationArgs {
        profile: ProfileArgs {
            profile: directory.path().join("offline.db"),
            password_file: None,
        },
        network: NetworkIdBytes(Vec::new()),
        invitation: "-".into(),
    };
    let mut output = Vec::new();

    let error = accept_invitation(
        &args,
        &Source::Stdin,
        &profile,
        std::io::repeat(b'0'),
        &mut output,
    )
    .unwrap_err();

    assert!(matches!(error, CommandError::InvalidNetwork));
    assert_eq!(output, b"");
}
