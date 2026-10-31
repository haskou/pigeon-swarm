// SPDX-License-Identifier: AGPL-3.0-only
//! A counting keystore adapter for the tests of the factor module and of the
//! factor modes of `local_protection` (compiled only under `cfg(test)`).
//!
//! It stands in for the hardware, not for cryptography: the ECDH kinds do a
//! real P-256 scalar multiplication with a software key (the ADR 0008 section
//! 2.11 device scalar), `linux-tpm` a real HMAC-SHA256 with a known key, and
//! the other behaviours return fixed or faulty bytes. It counts the presence
//! and raw-output calls and keeps the last hardware input it received, so a
//! test can prove what `crypto` asked for, and in which order.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use hmac::{Hmac, KeyInit as _, Mac as _};
use p256::elliptic_curve::sec1::ToSec1Point as _;
use p256::{NonZeroScalar, PublicKey};
use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::{
    Availability, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    RawOutput, T1Value,
};
use sha2::Sha256;

/// What the adapter does when asked for its raw output.
pub(crate) enum Behaviour {
    /// `x(scalar · peer)` of the received peer point, 32 bytes big-endian.
    SoftwareEcdh([u8; 32]),
    /// `HMAC-SHA256(key, message)` of the received message.
    SoftwareHmac([u8; 32]),
    /// These bytes, whatever the input (a stored value or a stand-in
    /// signature); the count written is their length.
    Fixed(Vec<u8>),
    /// The buffer filled with the bytes, but `count` reported as written.
    WrongCount { bytes: Vec<u8>, count: usize },
    /// 32 bytes that change at every call (a non-deterministic adapter).
    DifferentEachCall,
    /// This error.
    Fail(FactorSourceError),
}

/// The counting adapter.
pub(crate) struct TestSource {
    kind: FactorKind,
    presence: Presence,
    behaviour: Behaviour,
    presence_calls: AtomicUsize,
    raw_calls: AtomicUsize,
    /// The order of the calls: `'p'` for presence, `'r'` for raw output.
    calls: Mutex<String>,
    last_input: Mutex<Option<Vec<u8>>>,
}

impl TestSource {
    pub(crate) fn new(kind: FactorKind, presence: Presence, behaviour: Behaviour) -> Self {
        Self {
            kind,
            presence,
            behaviour,
            presence_calls: AtomicUsize::new(0),
            raw_calls: AtomicUsize::new(0),
            calls: Mutex::new(String::new()),
            last_input: Mutex::new(None),
        }
    }

    pub(crate) fn raw_calls(&self) -> usize {
        self.raw_calls.load(Ordering::SeqCst)
    }

    pub(crate) fn presence_calls(&self) -> usize {
        self.presence_calls.load(Ordering::SeqCst)
    }

    /// The calls in order: `p` presence, `r` raw output.
    pub(crate) fn call_order(&self) -> String {
        self.calls.lock().expect("calls lock").clone()
    }

    /// The bytes of the last hardware input (`None` before any call, empty
    /// for [`HardwareInput::Stored`]).
    pub(crate) fn last_input(&self) -> Option<Vec<u8>> {
        self.last_input.lock().expect("input lock").clone()
    }

    fn record(&self, call: char) {
        self.calls.lock().expect("calls lock").push(call);
    }
}

fn input_bytes(input: HardwareInput<'_>) -> Vec<u8> {
    match input {
        HardwareInput::EcdhPeer(point) => point.to_vec(),
        HardwareInput::HmacMessage(message) | HardwareInput::RsaDigest(message) => message.to_vec(),
        HardwareInput::Stored => Vec::new(),
    }
}

fn software_ecdh(scalar: &[u8; 32], input: HardwareInput<'_>) -> Vec<u8> {
    let HardwareInput::EcdhPeer(point) = input else {
        panic!("an ECDH kind gets a peer point");
    };
    let scalar = NonZeroScalar::try_from(&scalar[..]).expect("a valid test scalar");
    let peer = PublicKey::from_sec1_bytes(point).expect("a valid peer point");
    let shared = (peer.to_projective() * *scalar)
        .to_affine()
        .to_sec1_point(false);
    shared.as_bytes()[1..33].to_vec()
}

fn software_hmac(key: &[u8; 32], input: HardwareInput<'_>) -> Vec<u8> {
    let HardwareInput::HmacMessage(message) = input else {
        panic!("linux-tpm gets the fixed HMAC message");
    };
    let mut hmac = <Hmac<Sha256>>::new_from_slice(key).expect("any key length");
    hmac.update(message);
    hmac.finalize().into_bytes().to_vec()
}

impl FactorSource for TestSource {
    fn kind(&self) -> FactorKind {
        self.kind
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        self.presence_calls.fetch_add(1, Ordering::SeqCst);
        self.record('p');
        self.presence
    }

    fn create(
        &self,
        _locator: &mut KeyLocator,
        _value: Option<&T1Value>,
    ) -> Result<(), FactorSourceError> {
        Ok(())
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        let call = self.raw_calls.fetch_add(1, Ordering::SeqCst);
        self.record('r');
        *self.last_input.lock().expect("input lock") = Some(input_bytes(input));
        let (bytes, count) = match &self.behaviour {
            Behaviour::SoftwareEcdh(scalar) => {
                let bytes = software_ecdh(scalar, input);
                let count = bytes.len();
                (bytes, count)
            }
            Behaviour::SoftwareHmac(key) => {
                let bytes = software_hmac(key, input);
                let count = bytes.len();
                (bytes, count)
            }
            Behaviour::Fixed(bytes) => (bytes.clone(), bytes.len()),
            Behaviour::WrongCount { bytes, count } => (bytes.clone(), *count),
            Behaviour::DifferentEachCall => {
                let byte = u8::try_from(call % 200).expect("small") + 1;
                (vec![byte; 32], 32)
            }
            Behaviour::Fail(error) => return Err(*error),
        };
        let buffer = out.buffer_mut();
        let written = bytes.len().min(buffer.len());
        buffer[..written].copy_from_slice(&bytes[..written]);
        Ok(count)
    }
}
