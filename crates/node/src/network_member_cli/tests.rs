// SPDX-License-Identifier: AGPL-3.0-only
//! The commands on a data directory whose node has run once with a private network: what
//! they answer, and what they refuse before they touch a record.

use std::{fs, path::Path};

use pigeon_crypto::{device::DeviceId, identity_records::device_list::DeviceSet, mothers};
use pigeon_platform::{data_dir::private_tempdir, error_chain::chain_text};
use rusqlite::Connection;

use super::*;
use crate::{
    config::test_support::parse, directory::DIRECTORY_DB_FILE, networks::NETWORKS_FOLDER,
    records::make_database,
};

/// The private networks `one` and `two`; only the first has stores.
const NETWORKS: [&str; 2] = ["--private-network", "6f6e65,74776f"];

struct Place {
    root: tempfile::TempDir,
    config: Config,
}

fn id(network: &str) -> NetworkId {
    NetworkId::new(network.as_bytes().to_vec()).unwrap()
}

impl Place {
    fn new() -> Self {
        let root = private_tempdir().unwrap();
        let data = root.path().join("data");
        let arguments = [&["--data-dir", data.to_str().unwrap()], &NETWORKS[..]].concat();
        let place = Self {
            config: parse(&arguments),
            root,
        };
        for folder in [
            data.clone(),
            data.join(NETWORKS_FOLDER),
            place.folder("one"),
        ] {
            data_dir::prepare(&folder).unwrap();
        }
        make_database(&place.records()).unwrap();
        place
    }

    fn folder(&self, network: &str) -> PathBuf {
        let network = self.config.commanded_network(&id(network)).unwrap();
        self.config
            .data_dir
            .join(NETWORKS_FOLDER)
            .join(network.instance_name().as_str())
    }

    fn records(&self) -> PathBuf {
        self.folder("one").join(DIRECTORY_DB_FILE)
    }

    /// The file of an account with no device for the network `one`.
    fn member_file(&self, account: &mothers::Account) -> PathBuf {
        self.member_file_with(account, 1, &DeviceSet::new())
    }

    /// The file of an account with `devices` in its list; both records have the version `version`.
    fn member_file_with(
        &self,
        account: &mothers::Account,
        version: u64,
        devices: &DeviceSet,
    ) -> PathBuf {
        let bytes = MemberRecords {
            identity_doc: &account.doc(version, &["one"]),
            device_list: &account.device_list(version, devices),
        }
        .to_file()
        .unwrap();
        let path = self.root.path().join("member");
        fs::write(&path, bytes).unwrap();
        path
    }

    fn run_in(&self, network: &str, action: MemberAction) -> Result<String, MemberCliError> {
        let command = MemberCommand {
            network: id(network),
            action,
        };
        let mut out = Vec::new();
        run(&command, &self.config, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    fn run(&self, action: MemberAction) -> Result<String, MemberCliError> {
        self.run_in("one", action)
    }

    fn add(&self, account: &mothers::Account) -> Result<String, MemberCliError> {
        let file = self.member_file(account);
        self.run(MemberAction::Add { file })
    }
}

fn alice() -> mothers::Account {
    mothers::Account::of(mothers::provisioning_a())
}

fn bob() -> mothers::Account {
    mothers::Account::of(mothers::provisioning_b())
}

#[test]
fn an_account_is_added_listed_and_removed_by_the_text_of_its_id() {
    let place = Place::new();
    let account_id = alice().account_id_bytes();
    let text = hex::encode(&account_id);
    assert_eq!(text.len(), 64);
    assert!(text.starts_with(&format!("{:02x}{:02x}", account_id[0], account_id[1])));

    assert_eq!(
        place.add(&alice()).unwrap(),
        format!("added {text}\ndevice-list-version 1\nactive-devices 0\n")
    );
    assert_eq!(
        place.run(MemberAction::List).unwrap(),
        format!("{text} lists_network yes active_devices 0\n")
    );
    let raw = Connection::open(place.records()).unwrap();
    raw.execute(
        "UPDATE identity_docs SET record = ?1",
        [alice().doc(2, &["public"])],
    )
    .unwrap();
    assert_eq!(
        place.run(MemberAction::List).unwrap(),
        format!("{text} lists_network no active_devices 0\n")
    );
    let remove = || place.run(MemberAction::Remove { account_id });
    assert_eq!(remove().unwrap(), format!("removed {text}\n"));
    assert_eq!(place.run(MemberAction::List).unwrap(), "");
    assert!(matches!(
        remove(),
        Err(MemberCliError::Member(MemberError::UnknownAccount))
    ));
}

/// The numbers tell the owner an older list from the newest one: a revoked device is not counted.
#[test]
fn an_added_account_shows_the_version_and_the_active_devices_of_its_list() {
    let place = Place::new();
    let mut devices = DeviceSet::new();
    let keys: Vec<_> = (1..=3)
        .map(|id| {
            let key = mothers::device_auth_public_key();
            devices.add(DeviceId::new(id).unwrap(), key).unwrap();
            key
        })
        .collect();
    let mut without_one = devices.clone();
    without_one.revoke(&keys[1]).unwrap();

    for (version, devices, active) in [(4, &devices, 3), (7, &without_one, 2)] {
        let file = place.member_file_with(&alice(), version, devices);
        let added = place.run(MemberAction::Add { file }).unwrap();
        let (_, numbers) = added.split_once('\n').unwrap();
        assert_eq!(
            numbers,
            format!("device-list-version {version}\nactive-devices {active}\n")
        );
    }
}

/// The answer reads every member after the change: a damaged one does not hide that the account
/// entered.
#[test]
fn an_account_that_entered_beside_a_damaged_member_is_not_called_refused() {
    let place = Place::new();
    place.add(&alice()).unwrap();
    let raw = Connection::open(place.records()).unwrap();
    raw.execute("UPDATE device_lists SET join_state = x'00'", [])
        .unwrap();

    let added = place.add(&bob());

    assert!(matches!(added, Err(MemberCliError::AddedNotRead(_))));
    let places: i64 = raw
        .query_row("SELECT count(*) FROM admitted_identities", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(places, 2);
}

#[test]
fn a_network_takes_28_672_accounts_and_says_so_when_it_is_full() {
    let place = Place::new();
    let raw = Connection::open(place.records()).unwrap();
    raw.execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 28671)
         INSERT INTO admitted_identities (account_id)
         SELECT CAST(printf('%032d', i) AS BLOB) FROM n",
        [],
    )
    .unwrap();
    place.add(&alice()).unwrap();

    let refused = place.add(&bob()).unwrap_err();

    assert_eq!(
        chain_text(&refused),
        "nothing was changed: the network is full: it holds 28672 accounts"
    );
}

#[test]
fn a_network_that_is_not_one_of_the_node_or_has_no_stores_is_refused_and_nothing_is_made() {
    let place = Place::new();
    for network in ["public", "other"] {
        let refused = place.run_in(network, MemberAction::List);
        assert!(
            matches!(
                refused,
                Err(MemberCliError::Network(
                    PrivateNetworksError::UnknownNetwork { flag: "--network" }
                ))
            ),
            "{network}"
        );
    }
    let refused = place.run_in("two", MemberAction::List);
    assert!(matches!(refused, Err(MemberCliError::Files(_))));
    assert!(!place.folder("two").exists());
}

#[test]
fn a_file_that_is_missing_or_no_database_is_refused_and_stays_as_it_was() {
    let place = Place::new();
    for (content, missing) in [
        (None, true),
        (Some(&b""[..]), false),
        (Some(b"text"), false),
    ] {
        fs::remove_file(place.records()).ok();
        if let Some(content) = content {
            fs::write(place.records(), content).unwrap();
        }
        let refused = place.run(MemberAction::List).unwrap_err();
        let MemberCliError::Files(reason) = refused else {
            panic!("{refused:?}");
        };
        let expected = if missing {
            matches!(reason, FolderError::Missing { .. })
        } else {
            matches!(reason, FolderError::NotADatabase { .. })
        };
        assert!(expected, "{reason:?}");
        assert_eq!(fs::read(place.records()).ok().as_deref(), content);
    }
}

/// A table that is gone would come back empty, and the start of the node would take the
/// file for a whole one.
#[test]
fn a_file_with_other_tables_is_refused_and_keeps_them() {
    for table in ["member_changes", "device_lists"] {
        let place = Place::new();
        place.add(&alice()).unwrap();
        let raw = Connection::open(place.records()).unwrap();
        raw.execute_batch(&format!("DROP TABLE {table}")).unwrap();
        let tables = || {
            raw.prepare("SELECT name || coalesce(sql, '') FROM sqlite_master ORDER BY name")
                .unwrap()
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<Vec<String>, _>>()
                .unwrap()
        };
        let before = tables();
        for action in [
            MemberAction::Add {
                file: place.member_file(&bob()),
            },
            MemberAction::Remove {
                account_id: alice().account_id_bytes(),
            },
            MemberAction::List,
        ] {
            let refused = place.run(action.clone());
            assert!(
                matches!(
                    refused,
                    Err(MemberCliError::Files(FolderError::OtherSchema { .. }))
                ),
                "{table} {action:?}: {refused:?}"
            );
            assert_eq!(tables(), before, "{table} {action:?}");
        }
    }
}

#[test]
fn a_refusal_that_stored_revocations_does_not_say_that_nothing_was_changed() {
    let refusal = MemberError::StaleDeviceList { current: 5 };
    let refused = MemberCliError::from(MemberError::RevocationsTaken(Box::new(refusal)));
    assert_eq!(
        chain_text(&refused),
        "the account was refused: only the revocations of its device list were stored: the \
         network has version 5 of the device list, and this one is older"
    );
    let refusal = MemberError::StaleDocument { current: 4 };
    let refused = MemberCliError::from(MemberError::ListTaken(Box::new(refusal)));
    assert_eq!(
        chain_text(&refused),
        "the account was refused: only its device list was stored: the network has version 4 \
         of the identity document, and this one is older"
    );
}

#[test]
fn a_folder_that_others_can_open_is_refused() {
    let place = Place::new();
    let data = place.config.data_dir.clone();
    for folder in [
        data.clone(),
        data.join(NETWORKS_FOLDER),
        place.folder("one"),
    ] {
        let may = |bits| data_dir::set_permission_bits(Path::new(&folder), bits).unwrap();
        assert!(may(0o755));
        let refused = place.run(MemberAction::List).unwrap_err();
        assert!(may(0o700));
        assert!(
            matches!(
                refused,
                MemberCliError::DataDir(_) | MemberCliError::Files(FolderError::Folder(_))
            ),
            "{refused:?}"
        );
    }
    place.run(MemberAction::List).unwrap();
}

#[test]
fn a_member_file_that_is_refused_and_an_answer_that_cannot_be_written_are_errors() {
    struct Closed;
    impl io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let place = Place::new();
    let missing = place.root.path().join("no-file");
    let refused = place.run(MemberAction::Add { file: missing });
    assert!(matches!(refused, Err(MemberCliError::MemberFile(_))));

    let account_id = alice().account_id_bytes();
    for action in [
        MemberAction::Add {
            file: place.member_file(&alice()),
        },
        MemberAction::List,
        MemberAction::Remove { account_id },
    ] {
        let command = MemberCommand {
            network: id("one"),
            action,
        };
        let refused = run(&command, &place.config, &mut Closed);
        assert!(matches!(refused, Err(MemberCliError::Output(_))));
    }
}
