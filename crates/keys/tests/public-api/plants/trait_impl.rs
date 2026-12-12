// SPDX-License-Identifier: AGPL-3.0-only
// A libsignal trait implemented by a public Pigeon type.
// expect: trait `KyberPreKeyStore` from private dependency 'libsignal_protocol' in public interface
#[async_trait::async_trait(?Send)]
impl libsignal_protocol::KyberPreKeyStore for crate::session_store::SessionKyberPreKeys {
    async fn get_kyber_pre_key(
        &self,
        _: libsignal_protocol::KyberPreKeyId,
    ) -> Result<libsignal_protocol::KyberPreKeyRecord, libsignal_protocol::SignalProtocolError>
    {
        unimplemented!()
    }

    async fn save_kyber_pre_key(
        &mut self,
        _: libsignal_protocol::KyberPreKeyId,
        _: &libsignal_protocol::KyberPreKeyRecord,
    ) -> Result<(), libsignal_protocol::SignalProtocolError> {
        unimplemented!()
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        _: libsignal_protocol::KyberPreKeyId,
        _: libsignal_protocol::SignedPreKeyId,
        _: &libsignal_protocol::PublicKey,
    ) -> Result<(), libsignal_protocol::SignalProtocolError> {
        unimplemented!()
    }
}
