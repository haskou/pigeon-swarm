// SPDX-License-Identifier: AGPL-3.0-only
//! The mailbox side of the wrapper: the class U and class N connections and the
//! connector that opens them (ADR 0021 section 2.13).

use pigeon_crypto::{
    admission_token::AdmissionToken, identity_records::device_list::RemoteDevice,
    mailbox_key::MailboxKey, mailbox_registration::MailboxRegistration,
    mailbox_write_proof::PutSigner,
};
use pigeon_proto::{
    mailbox_id::MailboxId,
    mailbox_v1::{IntroBlobNames, MailboxBlobDigests},
};

use super::{Connection, Faulty, HeldIntro, HeldPut, Op, settle};
use pigeon_sdk::{
    error::{IntroSendError, TransportError},
    port::{
        IntroNode, IntroSigner, NodeConnector, NoticeEvent, NotifyError, OutboundNode,
        OwnIntroQueue, OwnMailboxNode, PutPermit, SendPermit,
    },
};

impl<C: NodeConnector> NodeConnector for Faulty<C> {
    type Own = Faulty<C::Own>;
    type Outbound = Faulty<C::Outbound>;

    async fn connect_own(&self, address: &str) -> Result<Self::Own, TransportError> {
        let verdict = self.dial(Connection::Own, address);
        let node = settle(&verdict, || self.inner.connect_own(address)).await?;
        Ok(self.connection(node, Connection::Own, address))
    }

    async fn connect_outbound(&self, address: &str) -> Result<Self::Outbound, TransportError> {
        let verdict = self.dial(Connection::Outbound, address);
        let node = settle(&verdict, || self.inner.connect_outbound(address)).await?;
        Ok(self.connection(node, Connection::Outbound, address))
    }
}

impl<N: OwnMailboxNode> OwnMailboxNode for Faulty<N> {
    async fn register(
        &mut self,
        record: &MailboxRegistration,
        permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        let verdict = self.begin(&self.call(Some(Op::Register)));
        settle(&verdict, || self.inner.register(record, permit)).await
    }

    fn node_peer_id(&self) -> Option<Vec<u8>> {
        self.inner.node_peer_id()
    }

    async fn register_admitted(
        &mut self,
        record: &MailboxRegistration,
        token: &AdmissionToken,
        permit: SendPermit<'_>,
    ) -> Result<(), TransportError> {
        let verdict = self.begin(&self.call(Some(Op::Register)));
        settle(&verdict, || {
            self.inner.register_admitted(record, token, permit)
        })
        .await
    }

    async fn fetch(&mut self, mailbox_key: &MailboxKey) -> Result<Vec<Vec<u8>>, TransportError> {
        let verdict = self.begin(&self.call(Some(Op::Fetch)));
        settle(&verdict, || self.inner.fetch(mailbox_key)).await
    }

    async fn confirm(
        &mut self,
        mailbox_key: &MailboxKey,
        confirm_ts_ms: u64,
        digests: &MailboxBlobDigests,
    ) -> Result<(), TransportError> {
        let verdict = self.begin(&self.call(Some(Op::Confirm)));
        settle(&verdict, || {
            self.inner.confirm(mailbox_key, confirm_ts_ms, digests)
        })
        .await
    }

    // The notify stream is no operation of the plan: it carries no request, so it is the inner
    // connection's, unchanged.
    async fn subscribe_mailbox(&mut self, mailbox_key: &MailboxKey) -> Result<(), NotifyError> {
        self.inner.subscribe_mailbox(mailbox_key).await
    }

    async fn next_mailbox_notice(&mut self) -> NoticeEvent {
        self.inner.next_mailbox_notice().await
    }
}

impl<N: OutboundNode> OutboundNode for Faulty<N> {
    async fn put(
        &mut self,
        mailbox: &MailboxId,
        blob: Vec<u8>,
        write_key: &dyn PutSigner,
        timestamp_ms: u64,
        permit: PutPermit<'_>,
    ) -> Result<(), TransportError> {
        let mut call = self.call(Some(Op::Put));
        call.mailbox = Some(*mailbox);
        call.first_byte = blob.first().copied();
        let verdict = self.begin(&call);
        if verdict.holds() {
            self.plan.keep_put(HeldPut {
                tag: self.tag,
                mailbox: *mailbox,
                blob,
            });
            return Ok(());
        }
        let result = settle(&verdict, || {
            self.inner
                .put(mailbox, blob, write_key, timestamp_ms, permit)
        })
        .await;
        self.plan.finish(&verdict, &result);
        result
    }
}

impl<N: IntroNode> IntroNode for Faulty<N> {
    async fn send_intro(
        &mut self,
        device: &RemoteDevice,
        blob: Vec<u8>,
        permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        let mut call = self.call(Some(Op::SendIntro));
        call.device = Some(device.device_id());
        call.first_byte = blob.first().copied();
        let verdict = self.begin(&call);
        if verdict.refuses_ticket() {
            return Err(IntroSendError::TicketRefused);
        }
        if verdict.holds() {
            self.plan.keep_intro(HeldIntro {
                tag: self.tag,
                device: *device,
                blob,
            });
            return Ok(());
        }
        settle(&verdict, || self.inner.send_intro(device, blob, permit)).await
    }

    async fn read_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let verdict = self.begin(&self.call(Some(Op::ReadIntro)));
        settle(&verdict, || self.inner.read_own_intro(own, signer)).await
    }

    async fn confirm_own_intro(
        &mut self,
        own: &OwnIntroQueue,
        names: &IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> Result<(), TransportError> {
        let verdict = self.begin(&self.call(Some(Op::ConfirmIntro)));
        settle(&verdict, || {
            self.inner.confirm_own_intro(own, names, signer)
        })
        .await
    }

    async fn subscribe_intro(
        &mut self,
        own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> Result<(), NotifyError> {
        self.inner.subscribe_intro(own, signer).await
    }

    async fn next_intro_notice(&mut self) -> NoticeEvent {
        self.inner.next_intro_notice().await
    }
}
