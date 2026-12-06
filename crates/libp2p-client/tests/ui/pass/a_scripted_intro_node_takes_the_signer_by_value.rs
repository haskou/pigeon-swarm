// SPDX-License-Identifier: AGPL-3.0-only
//! Control of the probes on the signer: an adapter written in this crate takes the `IntroSigner` by
//! value and signs the read and the confirm with it. Nothing runs when this file does.
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_proto::{challenge::ChallengeNonce, mailbox_v1::IntroBlobNames};
use pigeon_sdk::{
    error::{IntroSendError, TransportError},
    port::{IntroNode, IntroSigner, OwnIntroQueue, SendPermit},
};

struct Scripted {
    peer_id: Vec<u8>,
    nonce: ChallengeNonce,
    proofs: Vec<Vec<u8>>,
}

impl IntroNode for Scripted {
    async fn send_intro(
        &mut self,
        _device: &RemoteDevice,
        _blob: Vec<u8>,
        _permit: SendPermit<'_>,
    ) -> Result<(), IntroSendError> {
        Ok(())
    }

    async fn read_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        signer: IntroSigner<'_>,
    ) -> Result<Vec<Vec<u8>>, TransportError> {
        let proof = signer
            .sign_intro_read(&self.peer_id, &self.nonce)
            .map_err(TransportError::Proof)?;
        self.proofs.push(proof.as_bytes().to_vec());
        Ok(Vec::new())
    }

    async fn confirm_own_intro(
        &mut self,
        _own: &OwnIntroQueue,
        names: &IntroBlobNames,
        signer: IntroSigner<'_>,
    ) -> Result<(), TransportError> {
        let proof = signer
            .sign_intro_confirm(&self.peer_id, &self.nonce, names)
            .map_err(TransportError::Proof)?;
        self.proofs.push(proof.as_bytes().to_vec());
        Ok(())
    }
}

fn main() {}
