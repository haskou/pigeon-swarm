// SPDX-License-Identifier: AGPL-3.0-only
//! `Session::import_record` is private to crypto: an import always follows the read crypto
//! started, so no caller imports a record it holds from elsewhere.
use pigeon_crypto::session::Session;

fn probe() {
    let _ = Session::import_record(
        todo!(),
        todo!(),
        todo!(),
        todo!(),
        todo!(),
        todo!(),
        todo!(),
    );
}

fn main() {}
