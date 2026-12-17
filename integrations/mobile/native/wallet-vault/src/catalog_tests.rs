use super::ffi::*;
use crate::{ImportDraft, ImportKind, NativeVault};
use serde_json::{json, Value};
use std::{
    ffi::{CStr, CString},
    fs,
    path::Path,
    ptr,
};
use tempfile::tempdir;

const KEY: [u8; 32] = [13; 32];
const LEGACY_ID: &str = "watch\0🔑";
const LEGACY_ADDRESS: &str = "417E5F4552091A69125D5DFCB7B8C2659029395BDF";
const IMPORT_ADDRESS: &str = "TWer2Ygk5TEheHp3TPuYeqxmB6SsGZmaL6";
const WORDS: &str = "test test test test test test test test test test test junk";

fn install_watch(directory: &Path) {
    let snapshot = json!({
        "version":2, "index":[LEGACY_ID], "activeWalletId":null,
        "metadata":{(LEGACY_ID):{"id":LEGACY_ID, "type":"watch_only",
            "name":"private test label", "isWatchOnly":true, "address":LEGACY_ADDRESS}},
        "secrets":{}
    });
    NativeVault::new(directory, KEY)
        .migrate_snapshot(&serde_json::to_vec(&snapshot).unwrap())
        .unwrap();
}

fn import(directory: &Path) {
    let mut input = ImportDraft::new(ImportKind::Mnemonic);
    input.edit(WORDS).unwrap();
    let preview = input.preview(0).unwrap();
    NativeVault::new(directory, KEY)
        .import(&mut input, &preview, "import", "Test", "2026-01-01")
        .unwrap();
}

// Every C call opens the archive with a fresh key adapter and no cached state.
fn catalog(dir: &CStr, key: &[u8; 32]) -> Result<Value, i32> {
    unsafe {
        let mut out = ptr::dangling_mut();
        let status = tv_account_catalog(dir.as_ptr(), key.as_ptr(), &mut out);
        if status != 0 {
            assert!(out.is_null());
            return Err(status);
        }
        let catalog = serde_json::from_slice(CStr::from_ptr(out).to_bytes()).unwrap();
        tv_catalog_free(out);
        Ok(catalog)
    }
}

fn address(dir: &CStr, key: &[u8; 32], id: &[u8], capacity: usize) -> Result<String, i32> {
    unsafe {
        let mut bytes = vec![0xff; capacity];
        let status = tv_active_tron_address(
            dir.as_ptr(),
            key.as_ptr(),
            id.as_ptr(),
            id.len(),
            bytes.as_mut_ptr(),
            bytes.len(),
        );
        if status != 0 {
            assert!(bytes.iter().all(|byte| *byte == 0));
            return Err(status);
        }
        Ok(CStr::from_ptr(bytes.as_ptr().cast())
            .to_str()
            .unwrap()
            .to_owned())
    }
}

fn select(dir: &CStr, key: &[u8; 32], id: &[u8]) -> i32 {
    unsafe { tv_account_select(dir.as_ptr(), key.as_ptr(), id.as_ptr(), id.len()) }
}

#[test]
fn native_catalog_switches_reopened_import_and_legacy_hex_without_releasing_inactive_address() {
    let temp = tempdir().unwrap();
    let dir = CString::new(temp.path().to_str().unwrap()).unwrap();
    assert_eq!(catalog(&dir, &KEY), Err(7));
    install_watch(temp.path());
    assert_eq!(
        catalog(&dir, &KEY).unwrap(),
        json!({"walletIds":[LEGACY_ID],"activeWalletId":null})
    );
    assert_eq!(address(&dir, &KEY, LEGACY_ID.as_bytes(), 43), Err(7));
    import(temp.path());
    assert_eq!(
        catalog(&dir, &KEY).unwrap(),
        json!({"walletIds":[LEGACY_ID,"import"],"activeWalletId":"import"})
    );
    assert_eq!(address(&dir, &KEY, b"import", 35).unwrap(), IMPORT_ADDRESS);

    assert_eq!(select(&dir, &KEY, LEGACY_ID.as_bytes()), 0);
    assert_eq!(
        catalog(&dir, &KEY).unwrap(),
        json!({"walletIds":[LEGACY_ID,"import"],"activeWalletId":LEGACY_ID})
    );
    assert_eq!(
        address(&dir, &KEY, LEGACY_ID.as_bytes(), 43).unwrap(),
        LEGACY_ADDRESS
    );
    assert_eq!(address(&dir, &KEY, LEGACY_ID.as_bytes(), 42), Err(1));
    assert_eq!(address(&dir, &KEY, b"watch", 43), Err(7));
    assert_eq!(address(&dir, &KEY, b"import", 43), Err(7));
    assert_eq!(select(&dir, &KEY, b"import"), 0);
    assert_eq!(address(&dir, &KEY, b"import", 43).unwrap(), IMPORT_ADDRESS);
}

#[test]
fn stale_identity_bad_key_and_damaged_archive_fail_closed_without_overwriting_storage() {
    let temp = tempdir().unwrap();
    let dir = CString::new(temp.path().to_str().unwrap()).unwrap();
    install_watch(temp.path());
    assert_eq!(select(&dir, &KEY, LEGACY_ID.as_bytes()), 0);
    let file = temp.path().join("accounts.v3");
    let mut saved = fs::read(&file).unwrap();
    let wrong = [32; 32];
    assert_eq!(catalog(&dir, &wrong), Err(3));
    assert_eq!(address(&dir, &wrong, LEGACY_ID.as_bytes(), 43), Err(3));
    assert_eq!(select(&dir, &wrong, LEGACY_ID.as_bytes()), 3);
    for id in [b"watch".as_slice(), b"missing"] {
        assert_eq!(select(&dir, &KEY, id), 7);
    }
    for id in [b"".as_slice(), &[0xff]] {
        assert_eq!(select(&dir, &KEY, id), 1);
        assert_eq!(address(&dir, &KEY, id, 43), Err(1));
    }
    assert_eq!(fs::read(&file).unwrap(), saved);
    *saved.last_mut().unwrap() ^= 1;
    fs::write(&file, &saved).unwrap();
    assert_eq!(catalog(&dir, &KEY), Err(3));
    assert_eq!(select(&dir, &KEY, LEGACY_ID.as_bytes()), 3);
    assert_eq!(address(&dir, &KEY, LEGACY_ID.as_bytes(), 43), Err(3));
    assert_eq!(fs::read(&file).unwrap(), saved);
}

#[test]
fn interrupted_switch_reopens_to_one_complete_selection() {
    const CHILD_DIR: &str = "TRONOXA_TEST_VAULT_DIRECTORY";
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        NativeVault::new(Path::new(&path), KEY)
            .select_account(LEGACY_ID)
            .unwrap();
        panic!("expected process exit during selection");
    }
    for checkpoint in ["before-rename", "after-rename"] {
        let temp = tempdir().unwrap();
        let dir = CString::new(temp.path().to_str().unwrap()).unwrap();
        install_watch(temp.path());
        import(temp.path());
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "catalog_tests::interrupted_switch_reopens_to_one_complete_selection",
            ])
            .env(CHILD_DIR, temp.path())
            .env("TRONOXA_TEST_VAULT_CHECKPOINT", checkpoint)
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(77));
        let (id, expected_address, inactive) = if checkpoint == "before-rename" {
            ("import", IMPORT_ADDRESS, LEGACY_ID)
        } else {
            (LEGACY_ID, LEGACY_ADDRESS, "import")
        };
        assert_eq!(
            catalog(&dir, &KEY).unwrap(),
            json!({"walletIds":[LEGACY_ID,"import"], "activeWalletId":id})
        );
        assert_eq!(
            address(&dir, &KEY, id.as_bytes(), 43).unwrap(),
            expected_address
        );
        assert_eq!(address(&dir, &KEY, inactive.as_bytes(), 43), Err(7));
    }
}
