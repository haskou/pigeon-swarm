// SPDX-License-Identifier: AGPL-3.0-only
// PS-483 (ADR 0011 section 2.6, R2): the provenance of a session is read through
// `Session::provenance` and moved only by the functions of `pigeon-crypto`.
use pigeon_crypto::session::Session;
use pigeon_crypto::session::provenance::SessionProvenance;

fn main() {
    fn read(session: &Session) -> SessionProvenance {
        session.provenance
    }
    fn promote(session: &mut Session, value: SessionProvenance) {
        session.provenance = value;
    }
    let _ = (read, promote);
}
