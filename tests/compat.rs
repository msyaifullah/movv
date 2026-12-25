//! Files written by older movv versions must keep opening. These tests use a real vault made by
//! movv 0.1.0 (tests/fixtures/vault-0.1.0, see its README) and standard published test vectors,
//! so a dependency upgrade that changes any byte of the encryption fails here.

use movv::vault::Vault;
use std::path::{Path, PathBuf};

const PASSWORD: &str = "fixture password for tests";
const PHRASE: &str = "produce dad index just since damp grit cloth gate trash lunar bless";

/// A private copy of the fixture, so tests never change the files in the repository.
fn fixture() -> (tempfile::TempDir, PathBuf) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vault-0.1.0");
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("vault");
    std::fs::create_dir_all(home.join("blobs")).unwrap();
    for f in ["vault.json", "state.enc", "audit.log"] {
        std::fs::copy(src.join(f), home.join(f)).unwrap();
    }
    for e in std::fs::read_dir(src.join("blobs")).unwrap().flatten() {
        std::fs::copy(e.path(), home.join("blobs").join(e.file_name())).unwrap();
    }
    (tmp, home)
}

fn two_chunks() -> Vec<u8> {
    (0..(1024 * 1024 + 100)).map(|i: usize| ((i * 7 + 3) % 251) as u8).collect()
}

fn check_contents(v: &Vault) {
    let main = v.state.main_dir.clone();
    let mut out = Vec::new();
    v.read_file(&v.find_file(&main, "", "notes.txt").unwrap(), &mut out).unwrap();
    assert_eq!(out, b"hello from movv 0.1.0\n");
    let mut out = Vec::new();
    v.read_file(&v.find_file(&main, "", "two-chunks.bin").unwrap(), &mut out).unwrap();
    assert_eq!(out, two_chunks());
}

#[test]
fn vault_from_0_1_0_unlocks_and_reads() {
    let (_t, home) = fixture();
    assert!(Vault::unlock(&home, "wrong password, not this one").is_err());
    let v = Vault::unlock(&home, PASSWORD).expect("0.1.0 vault opens with its password");
    check_contents(&v);
    assert!(!v.audit_entries().expect("audit log from 0.1.0 still verifies").is_empty());
}

#[test]
fn vault_from_0_1_0_recovers_with_its_phrase() {
    let (_t, home) = fixture();
    let v = Vault::recover(&home, PHRASE, "a brand new password").expect("0.1.0 phrase still works");
    check_contents(&v);
    drop(v);
    let v = Vault::unlock(&home, "a brand new password").unwrap();
    check_contents(&v);
}
