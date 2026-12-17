use aes_gcm::{
    aead::{rand_core::RngCore, Aead, AeadCore, KeyInit, OsRng, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::{
    account::{ImportKind, Material},
    import_feedback::{suggestions, TvImportFeedback, MAX_INPUT_BYTES},
    snapshot::{Secrets, Snapshot, WalletMutation},
    TransferNetwork, VaultError,
};

const DOMAIN: &[u8] = b"tronoxa.native.wallet.v3";
const LEGACY_DOMAIN: &[u8] = b"tronoxa-wallet-vault-v2";

/// One draft per native input control. No serialization, text getter or Debug implementation.
pub struct ImportDraft {
    instance: [u8; 16],
    kind: ImportKind,
    text: Zeroizing<String>,
    revision: u64,
}

pub struct Preview {
    instance: [u8; 16],
    revision: u64,
    child: u32,
    address: String,
}

impl Preview {
    pub fn address(&self) -> &str {
        &self.address
    }
}

impl ImportDraft {
    pub fn new(kind: ImportKind) -> Self {
        let mut instance = [0; 16];
        OsRng.fill_bytes(&mut instance);
        Self {
            instance,
            kind,
            text: Zeroizing::default(),
            revision: 0,
        }
    }

    pub fn edit(&mut self, text: &str) -> Result<u64, VaultError> {
        // Invalidate previous previews even if the replacement input is rejected.
        self.text = Zeroizing::default();
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or(VaultError::Unavailable)?;
        if text.len() > MAX_INPUT_BYTES {
            return Err(VaultError::InvalidInput);
        }
        self.text.push_str(text);
        Ok(self.revision)
    }

    pub(super) fn feedback(&self) -> Result<TvImportFeedback, VaultError> {
        if self.kind != ImportKind::Mnemonic {
            return Err(VaultError::InvalidInput);
        }
        Ok(TvImportFeedback::inspect(&self.text, self.revision))
    }

    pub(super) fn suggestion(&self, revision: u64, index: u32) -> Result<&'static str, VaultError> {
        if self.revision != revision {
            return Err(VaultError::StaleDraft);
        }
        if self.kind != ImportKind::Mnemonic {
            return Err(VaultError::InvalidInput);
        }
        suggestions(&self.text)
            .get(index as usize)
            .copied()
            .ok_or(VaultError::InvalidInput)
    }

    // For rendering in the native control. A preview is always tied to the edit and path that produced it.
    pub fn preview(&self, child: u32) -> Result<Preview, VaultError> {
        let material = Material::parse(self.kind, &self.text, child)?;
        Ok(Preview {
            instance: self.instance,
            revision: self.revision,
            child,
            address: material.tron,
        })
    }
}

#[derive(Deserialize, Serialize)]
struct Stored {
    version: u8,
    source: Option<[u8; 32]>,
    snapshot: Snapshot,
    #[serde(default, skip_serializing_if = "Secrets::is_empty")]
    unindexed_secrets: Secrets,
}

#[derive(Deserialize)]
struct LegacyEnvelope {
    version: u8,
    algorithm: String,
    iv: String,
    ciphertext: String,
    tag: String,
}

pub struct NativeVault {
    directory: PathBuf,
    // Supplied by a native device-key adapter, never from React or a JS storage record.
    key: Zeroizing<[u8; 32]>,
}

impl NativeVault {
    pub fn new(directory: &Path, key: [u8; 32]) -> Self {
        Self {
            directory: directory.to_owned(),
            key: Zeroizing::new(key),
        }
    }

    fn file(&self) -> PathBuf {
        self.directory.join("accounts.v3")
    }

    fn lock(&self) -> Result<File, VaultError> {
        fs::create_dir_all(&self.directory).map_err(|_| VaultError::Unavailable)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.directory.join("accounts.lock"))
            .map_err(|_| VaultError::Unavailable)?;
        FileExt::lock_exclusive(&lock).map_err(|_| VaultError::Unavailable)?;
        Ok(lock)
    }

    fn decrypt(&self, record: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if record.len() < 1 + 12 + 16 || record[0] != 3 {
            return Err(VaultError::Corrupt);
        }
        let cipher = Aes256Gcm::new((&*self.key).into());
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&record[1..13]),
                Payload {
                    aad: DOMAIN,
                    msg: &record[13..],
                },
            )
            .map_err(|_| VaultError::Corrupt)?;
        Ok(Zeroizing::new(plain))
    }

    fn load(&self) -> Result<Option<Stored>, VaultError> {
        let record = match fs::read(self.file()) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(VaultError::Unavailable),
        };
        let plain = self.decrypt(&record)?;
        let stored: Stored = serde_json::from_slice(&plain).map_err(|_| VaultError::Corrupt)?;
        if stored.version != 3 {
            return Err(VaultError::Corrupt);
        }
        stored.snapshot.verify_index()?;
        Ok(Some(stored))
    }

    fn commit(&self, stored: &Stored) -> Result<(), VaultError> {
        let plain = Zeroizing::new(serde_json::to_vec(stored).map_err(|_| VaultError::Corrupt)?);
        let cipher = Aes256Gcm::new((&*self.key).into());
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let sealed = cipher
            .encrypt(
                &nonce,
                Payload {
                    aad: DOMAIN,
                    msg: &plain,
                },
            )
            .map_err(|_| VaultError::Unavailable)?;
        let mut tmp =
            NamedTempFile::new_in(&self.directory).map_err(|_| VaultError::Unavailable)?;
        tmp.write_all(&[3])
            .and_then(|_| tmp.write_all(&nonce))
            .and_then(|_| tmp.write_all(&sealed))
            .and_then(|_| tmp.as_file().sync_all())
            .and_then(|_| tmp.seek(SeekFrom::Start(0)))
            .map_err(|_| VaultError::Unavailable)?;
        let mut readback = Vec::new();
        tmp.read_to_end(&mut readback)
            .map_err(|_| VaultError::Unavailable)?;
        if self.decrypt(&readback)?.as_slice() != plain.as_slice() {
            return Err(VaultError::Corrupt);
        }
        #[cfg(test)]
        crate::crash_tests::checkpoint("before-rename");
        tmp.persist(self.file())
            .map_err(|_| VaultError::Unavailable)?;
        #[cfg(test)]
        crate::crash_tests::checkpoint("after-rename");
        #[cfg(unix)]
        File::open(&self.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| VaultError::Unavailable)?;
        Ok(())
    }

    // Fresh install must be explicitly selected by native bootstrap after checking legacy storage.
    // Import itself never treats a missing/corrupt vault as a new wallet.
    pub fn initialize_empty(&self) -> Result<(), VaultError> {
        let _lock = self.lock()?;
        if self.load()?.is_none() {
            self.commit(&Stored {
                version: 3,
                source: None,
                snapshot: Snapshot::empty(),
                unindexed_secrets: Secrets::new(),
            })?;
        }
        Ok(())
    }

    pub fn migrate_v2(&self, envelope: &[u8], old_key: &[u8; 32]) -> Result<usize, VaultError> {
        let envelope: LegacyEnvelope =
            serde_json::from_slice(envelope).map_err(|_| VaultError::Corrupt)?;
        if envelope.version != 2 || envelope.algorithm != "aes-256-gcm" {
            return Err(VaultError::Corrupt);
        }
        let iv = STANDARD
            .decode(envelope.iv)
            .map_err(|_| VaultError::Corrupt)?;
        let tag = STANDARD
            .decode(envelope.tag)
            .map_err(|_| VaultError::Corrupt)?;
        let mut sealed = STANDARD
            .decode(envelope.ciphertext)
            .map_err(|_| VaultError::Corrupt)?;
        if iv.len() != 12 || tag.len() != 16 {
            return Err(VaultError::Corrupt);
        }
        sealed.extend(tag);
        let plain = Zeroizing::new(
            Aes256Gcm::new(old_key.into())
                .decrypt(
                    Nonce::from_slice(&iv),
                    Payload {
                        msg: &sealed,
                        aad: LEGACY_DOMAIN,
                    },
                )
                .map_err(|_| VaultError::Corrupt)?,
        );
        self.migrate_snapshot(&plain)
    }

    // v1 entries are assembled by native SecureStore readers, never by JavaScript.
    pub fn migrate_snapshot(&self, bytes: &[u8]) -> Result<usize, VaultError> {
        let mut snapshot: Snapshot =
            serde_json::from_slice(bytes).map_err(|_| VaultError::Corrupt)?;
        let canonical =
            Zeroizing::new(serde_json::to_vec(&snapshot).map_err(|_| VaultError::Corrupt)?);
        let source: [u8; 32] = Sha256::digest(&*canonical).into();
        let _lock = self.lock()?;
        if let Some(current) = self.load()? {
            if current.source == Some(source) {
                return Ok(current.snapshot.count());
            }
            return Err(VaultError::MigrationConflict);
        }
        let unindexed_secrets = snapshot.separate_unindexed_secrets();
        snapshot.verify()?;
        let count = snapshot.count();
        self.commit(&Stored {
            version: 3,
            source: Some(source),
            snapshot,
            unindexed_secrets,
        })?;
        Ok(count)
    }

    pub fn import(
        &self,
        draft: &mut ImportDraft,
        preview: &Preview,
        id: &str,
        name: &str,
        created_at: &str,
    ) -> Result<(), VaultError> {
        if preview.instance != draft.instance || preview.revision != draft.revision {
            return Err(VaultError::StaleDraft);
        }
        let child = preview.child;
        let material = Material::parse(draft.kind, &draft.text, child)?;
        if material.tron != preview.address {
            return Err(VaultError::StaleDraft);
        }
        let _lock = self.lock()?;
        let mut current = self.load()?.ok_or(VaultError::Unavailable)?;
        if current.unindexed_secrets.contains_key(id) {
            return Err(VaultError::MigrationConflict);
        }
        current
            .snapshot
            .add(id, name, created_at, draft.kind, material, child)?;
        // Confirm import opens this account, including if the app exits before React refreshes.
        // Persist the selection and the wallet together so they cannot point at different commits.
        current.snapshot.activate(id)?;
        self.commit(&current)?;
        let reopened = self.load()?.ok_or(VaultError::Unavailable)?;
        if reopened.snapshot.active_tron_address(id)? != preview.address {
            return Err(VaultError::AddressMismatch);
        }
        draft.edit("")?;
        Ok(())
    }

    pub(super) fn catalog_json(&self) -> Result<String, VaultError> {
        let _lock = self.lock()?;
        let current = self.load()?.ok_or(VaultError::Unavailable)?;
        current.snapshot.catalog_json()
    }

    pub(super) fn public_metadata(&self) -> Result<String, VaultError> {
        let _lock = self.lock()?;
        self.load()?
            .ok_or(VaultError::Unavailable)?
            .snapshot
            .public_metadata()
    }

    pub(super) fn mutate_wallet(&self, json: &[u8]) -> Result<(), VaultError> {
        let req: WalletMutation =
            serde_json::from_slice(json).map_err(|_| VaultError::InvalidInput)?;
        let _lock = self.lock()?;
        let mut current = self.load()?.ok_or(VaultError::Unavailable)?;
        if current.unindexed_secrets.contains_key(&req.id) {
            return Err(VaultError::MigrationConflict);
        }
        current.snapshot.mutate(req)?;
        current.snapshot.verify_index()?;
        self.commit(&current)
    }

    pub(super) fn reveal_native(
        &self,
        id: &str,
        mnemonic_only: bool,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let _lock = self.lock()?;
        self.load()?
            .ok_or(VaultError::Unavailable)?
            .snapshot
            .reveal(id, mnemonic_only)
    }

    pub(super) fn select_account(&self, id: &str) -> Result<(), VaultError> {
        let _lock = self.lock()?;
        let mut current = self.load()?.ok_or(VaultError::Unavailable)?;
        current.snapshot.activate(id)?;
        let address = current.snapshot.active_tron_address(id)?;
        self.commit(&current)?;
        let reopened = self.load()?.ok_or(VaultError::Unavailable)?;
        if reopened.snapshot.active_tron_address(id)? != address {
            return Err(VaultError::AddressMismatch);
        }
        Ok(())
    }

    /// For trusted native receive UI. A stale render cannot resolve another account's address.
    pub fn active_tron_address(&self, expected_id: &str) -> Result<String, VaultError> {
        let _lock = self.lock()?;
        let current = self.load()?.ok_or(VaultError::Unavailable)?;
        Ok(current
            .snapshot
            .active_tron_address(expected_id)?
            .to_owned())
    }

    pub(super) fn sign_reviewed(
        &self,
        wallet_id: &str,
        network: TransferNetwork,
        sender: &str,
        payload: crate::transaction_review::SigningPayload<'_>,
    ) -> Result<[u8; 65], VaultError> {
        let _lock = self.lock()?;
        let current = self.load()?.ok_or(VaultError::Unavailable)?;
        current
            .snapshot
            .sign_reviewed(wallet_id, network, sender, payload)
    }

    pub(super) fn signer(
        &self,
        id: &str,
        network: TransferNetwork,
    ) -> Result<(String, String), VaultError> {
        let _lock = self.lock()?;
        self.load()?
            .ok_or(VaultError::Unavailable)?
            .snapshot
            .signer(id, network)
    }

    pub(super) fn verify_legacy_secret(&self, id: &str, bytes: &[u8]) -> Result<(), VaultError> {
        let _lock = self.lock()?;
        let stored = self.load()?.ok_or(VaultError::Unavailable)?;
        if stored.snapshot.secret_matches(id, bytes)
            || stored
                .unindexed_secrets
                .get(id)
                .is_some_and(|s| s.matches_bytes(bytes))
        {
            Ok(())
        } else {
            Err(VaultError::MigrationConflict)
        }
    }

    pub(super) fn clear_active(&self) -> Result<(), VaultError> {
        let _lock = self.lock()?;
        let mut current = self.load()?.ok_or(VaultError::Unavailable)?;
        current.snapshot.clear_active();
        self.commit(&current)
    }

    pub fn count(&self) -> Result<usize, VaultError> {
        let _lock = self.lock()?;
        Ok(self
            .load()?
            .ok_or(VaultError::Unavailable)?
            .snapshot
            .count())
    }
}
