// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control of the key-protection bans in `clippy.toml`.
//!
//! Each banned function or method is reached once, through one of the ways a
//! ban could be walked around: a `use ... as` rename, a glob import, a type
//! alias, the `<T>::` form, a plain function value and a call through
//! `&dyn FactorSource`. `tests/key_protection_bans.rs` runs clippy on this
//! example and counts one error per ban, so a ban that names something
//! unreachable, or a spelling clippy resolves differently, shows up as a
//! missing error.
//!
//! The control is compiled only with the `lint-negative-controls` feature (the
//! module below is empty without it), so no build of the crate ever calls
//! these functions from here; a default build sees only an empty `main`.

#[cfg(feature = "lint-negative-controls")]
mod control {
    use pigeon_crypto::local_protection::factor_modes::os_keychain::{
        ExistingRootKeyT1Wrap, create_with_os_keychain, rewrap_onto_os_keychain as renamed_rewrap,
    };
    use pigeon_crypto::local_protection::factor_modes::*;
    use pigeon_crypto::local_protection::{
        change_password as renamed_change_password, create_password_only,
        create_password_only_with_seed as renamed_create_with_seed, unlock_password_only,
    };
    use pigeon_platform::keystore::{FactorSource, KeyLocator};
    use pigeon_store::key_files::{KeyFiles, RemoveAnywayConfirmation as Confirmation};

    /// A name the type of the store goes by.
    type StoreFiles<'a> = KeyFiles<'a>;

    /// The password-only functions: a plain value, a rename and a value again.
    pub(super) fn password_only() {
        let _ = create_password_only;
        let _ = renamed_create_with_seed;
        let _ = unlock_password_only;
        let _ = renamed_change_password;
    }

    /// The factor-mode functions, reached through the glob import.
    pub(super) fn factor_modes() {
        let _ = create_with_factor;
        let _ = unlock_with_factor;
        let _ = change_password_with_factor;
    }

    /// The T1 wraps: a plain value, a rename and a method value.
    pub(super) fn os_keychain() {
        let _ = create_with_os_keychain;
        let _ = renamed_rewrap;
        let _ = ExistingRootKeyT1Wrap::into_attempt;
    }

    /// The T1 store: two calls through `&dyn FactorSource`, three method
    /// values in the `<T>::` form.
    pub(super) fn store(source: &dyn FactorSource) {
        let _ = source.available();
        let _ = source.prepare_locator();
        let _ = <dyn FactorSource>::create;
        let _ = <dyn FactorSource>::remove(source, &KeyLocator::new(vec![1]));
        let _ = <dyn FactorSource as FactorSource>::raw_output;
    }

    /// The attempt-list and kind-change steps of the store: through the type
    /// alias, the `<T>::` form and a plain method path.
    pub(super) fn key_files() {
        let _ = StoreFiles::record_attempt;
        let _ = StoreFiles::create_t1;
        let _ = <KeyFiles<'_>>::create_staging_database_for_attempt;
        let _ = <KeyFiles<'_>>::clean_up_attempts;
        let _ = KeyFiles::change_kind;
        let _ = KeyFiles::change_kind_to_t1;
        let _ = StoreFiles::create;
        let _ = <KeyFiles<'_>>::replace_root_key;
    }

    /// The remove-anyway: the call through the type alias, its preview through
    /// the `<T>::` form, and the mint of the confirmation through a rename of the
    /// type.
    pub(super) fn remove_anyway() {
        let _ = StoreFiles::remove_anyway;
        let _ = <KeyFiles<'_>>::remove_anyway_preview;
        let _ = Confirmation::confirmed_by_the_user;
    }
}

fn main() {
    #[cfg(feature = "lint-negative-controls")]
    {
        control::password_only();
        control::factor_modes();
        control::os_keychain();
        control::key_files();
        control::remove_anyway();
        let _ = control::store;
    }
}
