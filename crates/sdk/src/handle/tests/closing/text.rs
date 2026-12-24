// SPDX-License-Identifier: AGPL-3.0-only
//! A text to an accepted contact with two devices survives a close at any point of its send: after
//! the reopen the history holds it once and each device has one copy to send, and a resend at a
//! node that takes copies delivers each of them once. The accounts, records, bundles and sessions
//! are real; only the node is a double.

use std::{sync::Arc, time::Duration};

use pigeon_core::{
    account::Account,
    registration::{FIRST_VERSION, PublicationRoom, network_ids, test_support::first_batch},
};
use pigeon_crypto::{
    account::AccountId as CryptoAccountId,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    local_protection::MonotonicClock as _,
    mothers,
    registration_id::RegistrationId,
};
use pigeon_platform::{clock::SystemClock, monotonic::SuspendCountingClock};

use super::{
    super::{
        contact_list::home_with,
        fixture::{Home, card_of, network, roles, until, within},
        net::OpensAtTheEnd,
    },
    LOCK_BOUND, closes_in_time,
    held_mesh::{Held, Holds, handle_over},
};
use crate::{
    Profile,
    handle::{Handle, HistoryPageSize, OutgoingText},
    identifiers::AccountId,
    messenger::{Delivery, ResendReport},
    test_support::{mesh::Mesh, seed, signing},
};

const TEXT: &[u8] = b"to both devices";

/// Bob with `count` devices, whose records and bundles `mesh` serves: his account, document and
/// list.
fn bob_at(mesh: &Mesh, count: u8) -> (CryptoAccountId, Vec<u8>, Vec<u8>) {
    let public = || network_ids(&[b"public".to_vec()]).unwrap();
    let mut devices = DeviceSet::new();
    let mut account_and_doc = None;
    for number in 1..=count {
        let device_id = DeviceId::new(number).unwrap();
        let account = Account::for_device(
            seed::from_provisioning(mothers::provisioning_b()).unwrap(),
            device_id,
            RegistrationId::generate(),
        );
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let mut records = signing::first_records(&account, &key, public(), &SystemClock).unwrap();
        let batch = first_batch(
            &account.batch_signer(&key).unwrap(),
            &mut records.private_prekeys,
            b"mesh node",
            FIRST_VERSION,
            PublicationRoom::check(0, 3).unwrap(),
        )
        .unwrap();
        devices.add(device_id, key.public_key().unwrap()).unwrap();
        mesh.serve_bundle(
            *account.account_id().unwrap().as_bytes(),
            number,
            records.device_bundle.clone(),
            batch.one_time_prekeys,
        );
        account_and_doc.get_or_insert((account, records.identity_doc));
    }
    let (account, doc) = account_and_doc.unwrap();
    let (identity, identity_pq) = (account.identity().unwrap(), account.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let list = signing::device_list(&signer, FIRST_VERSION, &devices).unwrap();
    let id = account.account_id().unwrap();
    mesh.serve_records(*id.as_bytes(), doc.clone(), list.clone());
    (id, doc, list)
}

/// The own records a first message carries.
fn keep_own_records(profile: &Profile) {
    let account = profile.account(mothers::provisioning_a()).unwrap();
    let records = signing::first_records(
        &account,
        profile.device_key_for_test(),
        network_ids(&[b"public".to_vec()]).unwrap(),
        &SystemClock,
    )
    .unwrap();
    profile
        .keep_created_records(
            &account.account_id().unwrap(),
            &records.identity_doc,
            &records.device_list,
            &crate::identity::AccountCreation::for_tests(),
        )
        .unwrap();
}

/// A home that accepted Bob, and the node that takes copies for him.
struct Conversation {
    home: Home,
    mesh: Mesh,
    bob: CryptoAccountId,
}

impl Conversation {
    fn new() -> Self {
        Self::with_devices(2)
    }

    fn with_devices(count: u8) -> Self {
        let mesh = Mesh::default();
        let (bob, doc, list) = bob_at(&mesh, count);
        let home = home_with(|profile| {
            keep_own_records(profile);
            profile
                .add_contact_from_answers(&bob, &[(doc.as_slice(), list.as_slice())])
                .unwrap();
        });
        Self { home, mesh, bob }
    }

    async fn handle(&self, holds: &Arc<Holds>) -> Handle {
        handle_over(&self.home, &self.mesh, holds).await
    }

    /// Sends the text, closes the handle once `held` waits at the gate, and gives what the send
    /// answered for each device and how long the close took.
    async fn cut_a_send_at(&self, held: Held) -> (Vec<Delivery>, Duration) {
        let holds = Holds::of(held);
        let handle = self.handle(&holds).await;
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        holds.hold();
        let _open = OpensAtTheEnd(&holds.gate);
        let send = handle.send(
            receiver,
            &card_of(&self.bob),
            &public,
            OutgoingText::new(TEXT.to_vec()).unwrap(),
        );
        until(|| holds.waiting() == 1).await;
        let clock = SuspendCountingClock::process();
        let before = clock.now();
        closes_in_time(&handle).await;
        let took = clock.now().saturating_sub(before);
        let report = send.await.expect("the text of an accepted contact is kept");
        let answered = report.devices().iter();
        let answered = answered.map(|(_, delivery)| delivery.clone()).collect();
        (answered, took)
    }

    /// The copies left to send of each device address of Bob, read from the file.
    async fn copies_to_send(&self) -> Vec<usize> {
        let profile = self.home.reopened().await;
        let left = profile.outbox_left_rows(&self.bob).unwrap();
        assert!(left.awaiting.is_empty(), "no node took a copy");
        left.to_send.iter().map(|row| row.copies).collect()
    }

    /// The texts of the conversation with Bob, and what a resend at a node that takes copies did.
    async fn resend(&self) -> (Vec<Vec<u8>>, ResendReport) {
        let handle = self.handle(&Holds::of(Held::Nothing)).await;
        let account = AccountId::from_crypto(self.bob);
        let page = handle
            .history_page(&account, None, HistoryPageSize::default())
            .await
            .unwrap();
        let texts = page
            .messages()
            .iter()
            .map(|message| message.text().to_vec())
            .collect();
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        let report = handle
            .resend_queued(receiver, &account, &card_of(&self.bob), &public)
            .await
            .unwrap();
        handle.close().await.unwrap();
        (texts, report)
    }

    /// What the send of `held` left is one text and one copy for each device, and each copy goes
    /// out once after the reopen.
    async fn survives_a_close_at(&self, held: Held) {
        let (answered, _) = self.cut_a_send_at(held).await;
        assert!(
            matches!(answered.as_slice(), [Delivery::Queued, Delivery::Queued]),
            "{answered:?}"
        );
        assert_eq!(self.mesh.intro_attempts(), 0, "no node saw a copy yet");
        assert_eq!(self.copies_to_send().await, [1, 1]);

        let (texts, report) = self.resend().await;

        assert_eq!(texts, [TEXT.to_vec()], "one row in the history");
        assert_eq!((report.sent(), report.still_queued()), (2, 0), "{report:?}");
        let bob = *self.bob.as_bytes();
        assert_eq!(self.mesh.intro_recipients(), [(bob, 1), (bob, 2)]);
        let (_, again) = self.resend().await;
        assert_eq!(again.sent(), 0);
        assert_eq!(self.mesh.intro_recipients().len(), 2, "each copy went once");
    }
}

#[tokio::test]
async fn a_text_cut_in_its_first_dial_is_kept_for_each_device_and_goes_once_after_the_reopen() {
    Box::pin(within(async {
        Conversation::new()
            .survives_a_close_at(Held::DirectoryDials)
            .await;
    }))
    .await;
}

/// The copy of the first device is committed and its node never answers: the second device, which no
/// node was asked for, still has its copy.
#[tokio::test]
async fn a_text_cut_after_its_first_copy_was_committed_is_left_for_the_second_device_too() {
    Box::pin(within(async {
        Conversation::new()
            .survives_a_close_at(Held::IntroSends)
            .await;
    }))
    .await;
}

/// What a close waits for while a text is kept for every device of a contact, and the value that it
/// gives for the most devices one account has. A text cut in its first dial is kept in one
/// transaction; one cut after its first copy is kept once for each device left.
#[ignore = "a measurement of the lock bound: run it alone, on a quiet machine"]
#[tokio::test]
async fn a_close_during_a_send_to_many_devices_is_inside_the_lock_bound() {
    const FEW: u8 = 1;
    const MANY: u8 = 10;
    const MOST: u32 = 127;
    Box::pin(within(async {
        for (name, held) in [
            ("the first dial", Held::DirectoryDials),
            ("the first copy", Held::IntroSends),
        ] {
            let (_, few) = Conversation::with_devices(FEW).cut_a_send_at(held).await;
            let (answered, many) = Conversation::with_devices(MANY).cut_a_send_at(held).await;
            assert_eq!(answered.len(), usize::from(MANY));

            let each = many.saturating_sub(few) / u32::from(MANY - FEW);
            let most = few + each * (MOST - u32::from(FEW));
            println!(
                "close at {name}: {FEW} device {few:?}, {MANY} devices {many:?}, {MOST} devices \
                 {most:?} (computed)"
            );
            assert!(most < LOCK_BOUND);
        }
    }))
    .await;
}
