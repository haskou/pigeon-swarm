// SPDX-License-Identifier: AGPL-3.0-only
//! Fixture: the defining file. Clean except a new field constructor (24), a
//! free function that builds the key (27), a free function named like a
//! constructor (29), a trait function named like a constructor (33), a child
//! module (36), an included file (37) and a macro call that declares a child
//! module (38, `declare!` is in `lib.rs`). The test module (39) is clean.
pub struct DeviceAuthKey(Secret);
impl DeviceAuthKey {
    pub fn generate() -> Result<Self, Error> {
        Ok(Self(Secret::drawn()))
    }

    pub fn generate_hedged(root_key: &RootKey) -> Result<Self, Error> {
        Ok(Self(Secret::hedged(root_key)))
    }

    pub(crate) fn zeroed() -> Self {
        Self(Secret::zeroed())
    }

    pub fn sign(&self) -> Signature {
        sign_with(self)
    }
    pub fn quick() -> Self { Self(Secret::drawn()) }
}

pub fn sneaky() -> DeviceAuthKey { DeviceAuthKey(Secret::drawn()) }

pub fn generate() -> DeviceAuthKey { DeviceAuthKey(Secret::drawn()) }

pub trait Fresh { fn zeroed() -> Self; }
impl Fresh for DeviceAuthKey {
    fn zeroed() -> Self { Self(Secret::drawn()) }
}

mod raw;
include!("device_auth_extra.rs");
declare!(hidden);
#[cfg(test)]
mod tests {
    fn t() { let key = super::DeviceAuthKey(Secret::drawn()); }
}
