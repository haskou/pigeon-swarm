// SPDX-License-Identifier: AGPL-3.0-only
//! The control of the `messaging_target_*` fail cases: a card and a target both go to the send
//! family of the messenger and of the owned handle, a target reads its account and provenance,
//! and the handle future of a borrowed card stays `'static`, so the failures cannot be the harness.
use std::future::Future;

use pigeon_sdk::{
    AsMessagingTarget, ContactCard, Handle, MessagingTarget, Messenger, NetworkId, Receiver,
    ReceiverId, TargetProvenance,
    port::{DirectoryConnector, NodeConnector},
};

fn needs_static<F: Future + Send + 'static>(_future: F) {}

fn reads(target: &MessagingTarget) -> (&[u8; 32], TargetProvenance) {
    (target.account_bytes(), target.provenance())
}

fn either<T: AsMessagingTarget + ?Sized>(value: &T) -> MessagingTarget {
    value.messaging_target()
}

async fn sends<'p, C: NodeConnector + DirectoryConnector>(
    messenger: &Messenger<'p, C>,
    inbox: &mut Receiver<'p, C::Own, C::Outbound>,
    card: &ContactCard,
    target: &MessagingTarget,
    network: &NetworkId,
) {
    let _ = messenger.send(inbox, card, network, b"text").await;
    let _ = messenger.send(inbox, target, network, b"text").await;
    let _ = messenger.accept(inbox, target, network).await;
    let _ = messenger.confirm_senders(network, target).await;
    let _ = messenger.fetch_contact_profile(network, target).await;
}

fn handle_sends(handle: &Handle, receiver: ReceiverId, card: ContactCard, network: &NetworkId) {
    let target = MessagingTarget::from(&card);
    let by_card = handle.confirm_senders(network, &card);
    let by_target = handle.confirm_senders(network, &target);
    drop(card);
    drop(target);
    needs_static(by_card);
    needs_static(by_target);
    let _ = receiver;
}

fn main() {
    let _ = (
        reads,
        either::<ContactCard>,
        either::<MessagingTarget>,
        handle_sends,
    );
}
