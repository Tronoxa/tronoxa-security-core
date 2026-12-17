use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    fs,
    sync::{Arc, Barrier},
    thread,
};
use tempfile::tempdir;
use tronoxa_wallet_vault::{ImportDraft, ImportKind, NativeVault, VaultError};

// Public development vectors from TronWeb 6.5.1 and ethers. No live wallet data.
const WORDS: &str = "test test test test test test test test test test test junk";
const KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const CREATED: &str = "2026-01-01T00:00:00Z";

fn draft(kind: ImportKind, text: &str) -> ImportDraft {
    let mut draft = ImportDraft::new(kind);
    draft.edit(text).unwrap();
    draft
}

fn legacy() -> Value {
    json!({
      "version":2, "index":["mn","pk","watch"], "activeWalletId":"mn",
      "metadata":{
        "mn":{"id":"mn","type":"mnemonic","isWatchOnly":false,"address":"TB7mhtkvfhsRBRhe5FuRa4tFXSEyGDe4eA",
              "derivationPath":"m/44'/195'/0'/0/2","networkAddresses":{"bsc":"0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"}},
        "pk":{"id":"pk","type":"private_key","isWatchOnly":false,"address":"TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC",
              "networkAddresses":{"bsc":"0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"}},
        "watch":{"id":"watch","type":"watch_only","isWatchOnly":true,"address":"TWer2Ygk5TEheHp3TPuYeqxmB6SsGZmaL6"}
      }, "secrets":{"mn":WORDS,"pk":KEY}
    })
}

fn envelope(v: &Value) -> Vec<u8> {
    let cipher = Aes256Gcm::new((&[9u8; 32]).into());
    let mut ct = cipher
        .encrypt(
            Nonce::from_slice(&[1u8; 12]),
            Payload {
                aad: b"tronoxa-wallet-vault-v2",
                msg: &serde_json::to_vec(v).unwrap(),
            },
        )
        .unwrap();
    let tag = ct.split_off(ct.len() - 16);
    serde_json::to_vec(
        &json!({"version":2,"algorithm":"aes-256-gcm","iv":STANDARD.encode([1;12]),
                               "ciphertext":STANDARD.encode(ct),"tag":STANDARD.encode(tag)}),
    )
    .unwrap()
}

#[test]
fn app_derivation_vectors_and_input_validation() {
    let mut mn = draft(
        ImportKind::Mnemonic,
        &format!("   {}  ", WORDS.to_uppercase()),
    );
    assert_eq!(
        mn.preview(0).unwrap().address(),
        "TWer2Ygk5TEheHp3TPuYeqxmB6SsGZmaL6"
    );
    assert_eq!(
        mn.preview(2).unwrap().address(),
        "TB7mhtkvfhsRBRhe5FuRa4tFXSEyGDe4eA"
    );
    mn.edit(&WORDS.replace("junk", "test")).unwrap();
    assert!(mn.preview(0).is_err());
    let pk = draft(ImportKind::PrivateKey, &format!("0x{KEY}"));
    assert_eq!(
        pk.preview(0).unwrap().address(),
        "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC"
    );
    assert!(pk.preview(1).is_err());
    for invalid in ["0".repeat(64), "f".repeat(64), "not a key".into()] {
        assert!(draft(ImportKind::PrivateKey, &invalid).preview(0).is_err());
    }
}

#[test]
fn preview_cannot_cross_edits_or_controls() {
    let temp = tempdir().unwrap();
    let db = NativeVault::new(temp.path(), [7; 32]);
    db.initialize_empty().unwrap();
    let mut a = draft(ImportKind::PrivateKey, KEY);
    let b = draft(ImportKind::PrivateKey, KEY);
    assert_eq!(
        db.import(&mut a, &b.preview(0).unwrap(), "id", "Test", CREATED),
        Err(VaultError::StaleDraft)
    );
    let stale = a.preview(0).unwrap();
    assert!(a.edit(&"a".repeat(4097)).is_err());
    assert_eq!(
        db.import(&mut a, &stale, "id", "Test", CREATED),
        Err(VaultError::StaleDraft)
    );
    assert_eq!(db.count(), Ok(0));
}

#[test]
fn durable_native_import_and_retry() {
    let temp = tempdir().unwrap();
    let db = NativeVault::new(temp.path(), [7; 32]);
    let mut a = draft(ImportKind::Mnemonic, WORDS);
    let preview = a.preview(0).unwrap();
    assert_eq!(
        db.import(&mut a, &preview, "id", "Imported", CREATED),
        Err(VaultError::Unavailable)
    );
    db.initialize_empty().unwrap();
    db.import(&mut a, &preview, "id", "Imported", CREATED)
        .unwrap();
    assert!(a.preview(0).is_err());
    for entry in fs::read_dir(temp.path()).unwrap() {
        let bytes = fs::read(entry.unwrap().path()).unwrap();
        assert!(!bytes.windows(WORDS.len()).any(|s| s == WORDS.as_bytes()));
    }
    let reopened = NativeVault::new(temp.path(), [7; 32]);
    assert_eq!(reopened.count(), Ok(1));
    let mut retry = draft(ImportKind::Mnemonic, WORDS);
    let p = retry.preview(0).unwrap();
    reopened
        .import(&mut retry, &p, "id", "Imported", CREATED)
        .unwrap();
    assert_eq!(reopened.count(), Ok(1));
    let wrong = NativeVault::new(temp.path(), [4; 32]);
    assert_eq!(wrong.initialize_empty(), Err(VaultError::Corrupt));
    assert_eq!(reopened.count(), Ok(1));
}

#[test]
fn migration_keeps_exact_identities_and_never_overwrites_native_changes() {
    let temp = tempdir().unwrap();
    let db = NativeVault::new(temp.path(), [7; 32]);
    let old = envelope(&legacy());
    assert_eq!(db.migrate_v2(&old, &[9; 32]), Ok(3));
    let mut mn = draft(ImportKind::Mnemonic, WORDS);
    let p = mn.preview(3).unwrap();
    db.import(&mut mn, &p, "next", "Next", CREATED).unwrap();
    assert_eq!(db.migrate_v2(&old, &[9; 32]), Ok(4));
    let mut different = legacy();
    different["activeWalletId"] = json!("pk");
    assert_eq!(
        db.migrate_v2(&envelope(&different), &[9; 32]),
        Err(VaultError::MigrationConflict)
    );
    assert_eq!(db.count(), Ok(4));
}

#[test]
fn interrupted_or_invalid_migration_preserves_source() {
    let temp = tempdir().unwrap();
    let db = NativeVault::new(temp.path(), [7; 32]);
    let old = envelope(&legacy());
    let path = temp.path().join("old-v2");
    fs::write(&path, &old).unwrap();
    assert_eq!(db.migrate_v2(&old, &[8; 32]), Err(VaultError::Corrupt));
    let mut changed = legacy();
    changed["metadata"]["mn"]["networkAddresses"]["bsc"] = json!("wrong");
    assert_eq!(
        db.migrate_v2(&envelope(&changed), &[9; 32]),
        Err(VaultError::AddressMismatch)
    );
    changed = legacy();
    changed["metadata"]["mn"]["derivationPath"] = json!("m/44'/195'/0'/0/0");
    assert_eq!(
        db.migrate_v2(&envelope(&changed), &[9; 32]),
        Err(VaultError::AddressMismatch)
    );
    assert!(!temp.path().join("accounts.v3").exists());
    fs::write(temp.path().join(".partial"), b"interrupted temporary write").unwrap();
    assert_eq!(db.migrate_v2(&fs::read(&path).unwrap(), &[9; 32]), Ok(3));
    assert_eq!(fs::read(&path).unwrap(), old);
    let target = temp.path().join("accounts.v3");
    let mut bytes = fs::read(&target).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&target, &bytes).unwrap();
    assert_eq!(db.migrate_v2(&old, &[9; 32]), Err(VaultError::Corrupt));
    assert_eq!(fs::read(target).unwrap(), bytes);
}

#[test]
fn concurrent_duplicate_is_committed_once() {
    let temp = tempdir().unwrap();
    let db = Arc::new(NativeVault::new(temp.path(), [7; 32]));
    db.initialize_empty().unwrap();
    let gate = Arc::new(Barrier::new(2));
    let jobs: Vec<_> = (0..2)
        .map(|i| {
            let db = db.clone();
            let gate = gate.clone();
            thread::spawn(move || {
                let mut d = draft(ImportKind::PrivateKey, KEY);
                let p = d.preview(0).unwrap();
                gate.wait();
                db.import(&mut d, &p, &i.to_string(), "Imported", CREATED)
            })
        })
        .collect();
    let results: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
    assert!(results.contains(&Ok(())) && results.contains(&Err(VaultError::DuplicateAddress)));
    assert_eq!(db.count(), Ok(1));
}

#[test]
fn legacy_watch_only_and_missing_fields_fail_closed() {
    let temp = tempdir().unwrap();
    let db = NativeVault::new(temp.path(), [7; 32]);
    let mut invalid = legacy();
    invalid["metadata"]["watch"]["address"] = json!("TWer2Ygk5TEheHp3TPuYeqxmB6SsGZmaL7");
    assert_eq!(
        db.migrate_snapshot(&serde_json::to_vec(&invalid).unwrap()),
        Err(VaultError::Corrupt)
    );
    invalid = legacy();
    invalid.as_object_mut().unwrap().remove("activeWalletId");
    assert_eq!(
        db.migrate_snapshot(&serde_json::to_vec(&invalid).unwrap()),
        Err(VaultError::Corrupt)
    );
    invalid = legacy();
    invalid["secrets"]["watch"] = json!(WORDS);
    assert_eq!(
        db.migrate_snapshot(&serde_json::to_vec(&invalid).unwrap()),
        Err(VaultError::Corrupt)
    );
    assert!(!temp.path().join("accounts.v3").exists());
    assert_eq!(
        db.migrate_snapshot(&serde_json::to_vec(&legacy()).unwrap()),
        Ok(3)
    );
}

#[test]
fn migration_preserves_legacy_hex_address_and_unindexed_secret() {
    let temp = tempdir().unwrap();
    let device_key = [7; 32];
    let db = NativeVault::new(temp.path(), device_key);
    let mut data = legacy();
    let hex_address = "41aA000000000000000000000000000000000000aA";
    let orphan = "fixture data from interrupted legacy import";
    data["metadata"]["watch"]["address"] = json!(hex_address);
    data["secrets"]["interrupted"] = json!(orphan);
    let source = envelope(&data);
    assert_eq!(db.migrate_v2(&source, &[9; 32]), Ok(3));

    let mut mn = draft(ImportKind::Mnemonic, WORDS);
    let preview = mn.preview(5).unwrap();
    assert_eq!(
        db.import(&mut mn, &preview, "interrupted", "Next", CREATED),
        Err(VaultError::MigrationConflict)
    );
    db.import(&mut mn, &preview, "new-wallet", "Next", CREATED)
        .unwrap();
    let reopened = NativeVault::new(temp.path(), device_key);
    assert_eq!(reopened.migrate_v2(&source, &[9; 32]), Ok(4));

    // Inspect the synthetic fixture with its test key. Production exposes no getter.
    let record = fs::read(temp.path().join("accounts.v3")).unwrap();
    assert!(!record
        .windows(orphan.len())
        .any(|window| window == orphan.as_bytes()));
    let bytes = Aes256Gcm::new((&device_key).into())
        .decrypt(
            Nonce::from_slice(&record[1..13]),
            Payload {
                aad: b"tronoxa.native.wallet.v3",
                msg: &record[13..],
            },
        )
        .unwrap();
    let stored: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(stored["unindexed_secrets"]["interrupted"], orphan);
    let snapshot = &stored["snapshot"];
    assert_eq!(snapshot["metadata"]["watch"]["address"], hex_address);
    assert!(snapshot["metadata"].get("interrupted").is_none());
    assert!(snapshot["secrets"].get("interrupted").is_none());
    assert!(!snapshot["index"]
        .as_array()
        .unwrap()
        .contains(&json!("interrupted")));
}

#[test]
fn invalid_watch_only_hex_address_does_not_migrate() {
    let temp = tempdir().unwrap();
    let db = NativeVault::new(temp.path(), [7; 32]);
    for bad in [
        "40aA000000000000000000000000000000000000aA",
        "41aA000000000000000000000000000000000000az",
    ] {
        let mut data = legacy();
        data["metadata"]["watch"]["address"] = json!(bad);
        assert_eq!(
            db.migrate_snapshot(&serde_json::to_vec(&data).unwrap()),
            Err(VaultError::Corrupt)
        );
    }
}

#[test]
fn twenty_four_words_and_duplicate_name_keep_app_semantics() {
    let temp = tempdir().unwrap();
    let db = NativeVault::new(temp.path(), [7; 32]);
    db.initialize_empty().unwrap();
    let words = format!("{}art", "abandon ".repeat(23));
    let mut mn = draft(ImportKind::Mnemonic, &words);
    let preview = mn.preview(0).unwrap();
    db.import(&mut mn, &preview, "mn", "My   Wallet", CREATED)
        .unwrap();
    let mut pk = draft(ImportKind::PrivateKey, KEY);
    let account = pk.preview(0).unwrap();
    assert_eq!(
        db.import(&mut pk, &account, "pk", "my wallet", CREATED),
        Err(VaultError::DuplicateName)
    );
    db.import(&mut pk, &account, "pk", "", CREATED).unwrap();
    assert_eq!(db.count(), Ok(2));
}
