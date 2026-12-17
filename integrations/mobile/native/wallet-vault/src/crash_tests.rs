use crate::NativeVault;
use std::{env, fs, path::Path, process::Command};

const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/mobile-v2.json");
const MARKER: &str = "TRONOXA_TEST_VAULT_CHECKPOINT";
const DIRECTORY: &str = "TRONOXA_TEST_VAULT_DIRECTORY";

pub(crate) fn checkpoint(point: &str) {
    if env::var(MARKER).as_deref() == Ok(point) && env::var_os(DIRECTORY).is_some() {
        // Only compiled into the unit-test binary. Exit without running drop handlers.
        std::process::exit(77);
    }
}

#[test]
fn kill_and_resume_real_mobile_codec_migration() {
    if let Some(directory) = env::var_os(DIRECTORY) {
        let vault = NativeVault::new(Path::new(&directory), [7; 32]);
        let source = fs::read(Path::new(&directory).join("source.v2")).unwrap();
        vault.migrate_v2(&source, &[9; 32]).unwrap();
        panic!("child did not reach requested checkpoint");
    }
    for point in ["before-rename", "after-rename"] {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.v2");
        fs::write(&source, FIXTURE).unwrap();
        let result = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "crash_tests::kill_and_resume_real_mobile_codec_migration",
            ])
            .env(MARKER, point)
            .env(DIRECTORY, directory.path())
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(77));
        assert_eq!(
            directory.path().join("accounts.v3").exists(),
            point == "after-rename"
        );
        assert_eq!(fs::read(&source).unwrap(), FIXTURE);
        let resumed = NativeVault::new(directory.path(), [7; 32]);
        assert_eq!(resumed.migrate_v2(FIXTURE, &[9; 32]), Ok(1));
        assert_eq!(resumed.count(), Ok(1));
    }
}

#[test]
fn interrupted_import_reopens_the_previous_or_the_complete_new_account() {
    use crate::{ImportDraft, ImportKind};
    const TEST_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const ADDRESS: &str = "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC";
    const NEW_ID: &str = "a3c2ff93-0057-41a9-8de3-19ba841f546b";
    if let Some(directory) = env::var_os(DIRECTORY) {
        let vault = NativeVault::new(Path::new(&directory), [7; 32]);
        let mut input = ImportDraft::new(ImportKind::PrivateKey);
        input.edit(TEST_KEY).unwrap();
        let preview = input.preview(0).unwrap();
        vault
            .import(
                &mut input,
                &preview,
                NEW_ID,
                "import",
                "2026-01-01T00:00:00Z",
            )
            .unwrap();
        panic!("expected the simulated process exit");
    }
    for point in ["before-rename", "after-rename"] {
        let directory = tempfile::tempdir().unwrap();
        let vault = NativeVault::new(directory.path(), [7; 32]);
        vault.initialize_empty().unwrap();
        let mut input = ImportDraft::new(ImportKind::Mnemonic);
        input
            .edit("test test test test test test test test test test test junk")
            .unwrap();
        let preview = input.preview(2).unwrap();
        vault
            .import(
                &mut input,
                &preview,
                "first",
                "first",
                "2026-01-01T00:00:00Z",
            )
            .unwrap();
        let result = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "crash_tests::interrupted_import_reopens_the_previous_or_the_complete_new_account",
            ])
            .env(MARKER, point)
            .env(DIRECTORY, directory.path())
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(77));
        let reopened = NativeVault::new(directory.path(), [7; 32]);
        if point == "before-rename" {
            assert_eq!(reopened.count(), Ok(1));
            assert_eq!(
                reopened.active_tron_address("first").unwrap(),
                preview.address()
            );
            assert!(reopened.active_tron_address(NEW_ID).is_err());
        } else {
            assert_eq!(reopened.count(), Ok(2));
            assert_eq!(reopened.active_tron_address(NEW_ID).unwrap(), ADDRESS);
            assert!(reopened.active_tron_address("first").is_err());
        }
    }
}
