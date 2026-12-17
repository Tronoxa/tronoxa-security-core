use super::{ffi::*, *};
use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::ptr;

const KEY: [u8; 32] = [9; 32];
const HEX: &str = "417E5F4552091A69125D5DFCB7B8C2659029395BDF";
const WORDS: &str = "test test test test test test test test test test test junk";
const TRON: &str = "TWer2Ygk5TEheHp3TPuYeqxmB6SsGZmaL6";
const PK_ADDRESS: &str = "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC";
const BSC: &str = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";

fn change(dir: &CStr, mut req: Value) -> i32 {
    req["at"] = json!("2026-05-06T12:00:00Z");
    let input = serde_json::to_vec(&req).unwrap();
    unsafe { tv_wallet_mutate(dir.as_ptr(), KEY.as_ptr(), input.as_ptr(), input.len()) }
}
fn metadata(dir: &CStr) -> Value {
    unsafe {
        let mut out = ptr::null_mut();
        assert_eq!(tv_wallet_metadata(dir.as_ptr(), KEY.as_ptr(), &mut out), 0);
        let result = serde_json::from_slice(CStr::from_ptr(out).to_bytes()).unwrap();
        tv_catalog_free(out);
        result
    }
}
fn secret(dir: &CStr, id: &str, scope: u32) -> Result<String, i32> {
    unsafe {
        let mut out = TvSecretBytes {
            data: ptr::dangling_mut(),
            len: 2,
        };
        let code = tv_native_reveal(
            dir.as_ptr(),
            KEY.as_ptr(),
            id.as_ptr(),
            id.len(),
            scope,
            &mut out,
        );
        if code != 0 {
            assert!(out.data.is_null());
            assert_eq!(out.len, 0);
            return Err(code);
        }
        let text = std::str::from_utf8(std::slice::from_raw_parts(out.data, out.len))
            .unwrap()
            .to_owned();
        tv_secret_free(&mut out);
        assert!(out.data.is_null());
        assert_eq!(out.len, 0);
        tv_secret_free(&mut out);
        Ok(text)
    }
}

#[test]
fn generated_and_derived_accounts_keep_public_metadata_and_secrets_separate() {
    let temp = tempfile::tempdir().unwrap();
    let dir = CString::new(temp.path().to_str().unwrap()).unwrap();
    NativeVault::new(temp.path(), KEY)
        .initialize_empty()
        .unwrap();
    assert_ne!(
        change(&dir, json!({"op":"create","name":"","words":15,"id":"bad"})),
        0
    );
    for (id, count) in [("first", 12), ("second", 24)] {
        assert_eq!(
            change(&dir, json!({"op":"create","words":count,"id":id,"name":""})),
            0
        );
        let phrase = secret(&dir, id, 1).unwrap();
        assert_eq!(bip39::Mnemonic::parse(&phrase).unwrap().word_count(), count);
        let visible = metadata(&dir);
        assert!(!visible.to_string().contains(&phrase));
        let account = visible["wallets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["id"] == id)
            .unwrap();
        let mut draft = ImportDraft::new(ImportKind::Mnemonic);
        draft.edit(&phrase).unwrap();
        assert_eq!(account["address"], draft.preview(0).unwrap().address());
        assert_eq!(account["needsBackup"], true);
    }
    assert_eq!(change(&dir, json!({"op":"markBackedUp","id":"first"})), 0);
    assert_eq!(
        change(
            &dir,
            json!({"op":"derive","sourceId":"first","id":"child","name":""})
        ),
        0
    );
    let visible = metadata(&dir);
    assert_eq!(visible["wallets"][0]["needsBackup"], false);
    assert_eq!(visible["wallets"][1]["name"], "My Wallet 2");
    assert_eq!(visible["wallets"][2]["name"], "My Wallet 3");
    assert_eq!(visible["wallets"][2]["derivationPath"], "m/44'/195'/0'/0/1");
    assert_eq!(visible["wallets"][2]["derivationSourceWalletId"], "first");
    assert_eq!(secret(&dir, "first", 1), secret(&dir, "child", 1));
    assert_eq!(
        change(
            &dir,
            json!({"op":"rename","id":"child","name":"my   wallet"})
        ),
        6
    );
    assert_eq!(
        change(&dir, json!({"op":"rename","id":"child","name":"Child"})),
        0
    );
    assert_eq!(change(&dir, json!({"op":"default","id":"child"})), 0);
    assert_eq!(metadata(&dir)["wallets"][0]["isDefault"], false);
    assert_eq!(
        change(
            &dir,
            json!({"op":"delete","id":"child","secret":"forbidden"})
        ),
        1
    );
    assert_eq!(metadata(&dir)["wallets"][2]["name"], "Child");
    assert_eq!(change(&dir, json!({"op":"delete","id":"child"})), 0);
    assert_eq!(metadata(&dir)["wallets"][0]["isDefault"], true);
    assert_eq!(secret(&dir, "child", 0), Err(7));

    assert_eq!(
        change(
            &dir,
            json!({"op":"watch","id":"watch","address":HEX,"name":"","bsc":BSC.to_ascii_lowercase()})
        ),
        0
    );
    assert_eq!(metadata(&dir)["wallets"][2]["networkAddresses"]["bsc"], BSC);
    assert_eq!(secret(&dir, "watch", 0), Err(7));
    assert_eq!(
        change(
            &dir,
            json!({"op":"derive","sourceId":"watch","name":"","id":"no"})
        ),
        7
    );
    assert_eq!(
        change(
            &dir,
            json!({"op":"watch","id":"bad","address":TRON,"bsc":"not-an-address","name":""})
        ),
        1
    );
}

#[test]
fn migrated_metadata_is_allowlisted_and_legacy_secret_must_match_prior_to_retirement() {
    let temp = tempfile::tempdir().unwrap();
    let dir = CString::new(temp.path().to_str().unwrap()).unwrap();
    let pk = format!("{:064x}", 1);
    let legacy = json!({"version":2,"index":["test","pk"],"activeWalletId":"test",
        "metadata":{"test":{"id":"test","type":"mnemonic","isWatchOnly":false,"address":TRON,"name":"Wallet",
            "derivationPath":"m/44'/195'/0'/0/0","networkAddresses":{"testSignKey":WORDS},
            "encryptedSecretReference":WORDS,"arbitraryPrivateField":WORDS},
            "pk":{"id":"pk","type":"private_key","isWatchOnly":false,"address":PK_ADDRESS}},
        "secrets":{"test":WORDS,"pk":pk,"orphan":"old orphan"}});
    NativeVault::new(temp.path(), KEY)
        .migrate_snapshot(&serde_json::to_vec(&legacy).unwrap())
        .unwrap();
    let before = metadata(&dir);
    assert!(!before.to_string().contains(WORDS));
    assert_eq!(
        before["wallets"][0]["encryptedSecretReference"],
        "wallet.secret.test"
    );
    assert!(before["wallets"][0].get("networkAddresses").is_none());
    assert_eq!(change(&dir, json!({"op":"provisionBsc","id":"pk"})), 0);
    assert_eq!(metadata(&dir)["wallets"][1]["networkAddresses"]["bsc"], BSC);
    assert_eq!(secret(&dir, "pk", 0), Ok(pk.clone()));
    assert_eq!(secret(&dir, "pk", 1), Err(7));
    assert_eq!(secret(&dir, "pk", 2), Err(1));
    assert_eq!(secret(&dir, "orphan", 0), Err(7));
    unsafe {
        let verify = |id: &str, old: &str| {
            tv_verify_legacy_secret(
                dir.as_ptr(),
                KEY.as_ptr(),
                id.as_ptr(),
                id.len(),
                old.as_ptr(),
                old.len(),
            )
        };
        assert_eq!(verify("pk", &pk), 0);
        assert_eq!(verify("orphan", "old orphan"), 0);
        assert_eq!(verify("pk", WORDS), 8);
        assert_eq!(verify("unknown", &pk), 8);
        assert_eq!(
            tv_account_select(dir.as_ptr(), KEY.as_ptr(), ptr::null(), 0),
            0
        );
    }
    assert!(metadata(&dir)["activeWalletId"].is_null());
}
