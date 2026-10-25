// SPDX-License-Identifier: AGPL-3.0-only
//! [`IntroQueueKeys`] over `pigeon-crypto`.

use pigeon_crypto::intro_queue_key::intro_queue_key;
use pigeon_proto::mailbox_v1::{IntroQueueKey, limits::ACCOUNT_ID_BYTES};

use crate::intro::ports::IntroQueueKeys;

/// The queue key of ADR 0021 section 2.7,
/// `SHA-256("pigeon.intro-queue-key.v1" || account_id || u8 device_id)`, computed
/// by `pigeon-crypto`: the node never hashes (ADR 0004).
#[derive(Clone, Copy, Debug, Default)]
pub struct CryptoIntroQueueKeys;

impl IntroQueueKeys for CryptoIntroQueueKeys {
    fn queue_key(&self, account_id: &[u8; ACCOUNT_ID_BYTES], device_id: u8) -> IntroQueueKey {
        intro_queue_key(account_id, device_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The frozen vector of `pigeon-crypto` (`intro_queue_key::tests`) for the
    /// account `[0; 32]` and device 1 is not repeated here; this pins that the
    /// adapter is that function and not a lookalike (another prefix, a swapped
    /// argument, a dropped device byte).
    #[test]
    fn the_adapter_is_the_crypto_function() {
        for (account, device) in [
            ([0_u8; 32], 1_u8),
            ([7; 32], 1),
            ([7; 32], 2),
            ([9; 32], 127),
        ] {
            assert_eq!(
                CryptoIntroQueueKeys.queue_key(&account, device),
                intro_queue_key(&account, device)
            );
        }
    }

    #[test]
    fn the_key_depends_on_the_account_and_on_the_device() {
        let keys = CryptoIntroQueueKeys;
        let base = keys.queue_key(&[7; 32], 1);
        assert_ne!(base, keys.queue_key(&[8; 32], 1));
        assert_ne!(base, keys.queue_key(&[7; 32], 2));
        assert_eq!(base, keys.queue_key(&[7; 32], 1));
    }
}
