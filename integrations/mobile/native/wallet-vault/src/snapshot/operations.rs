use super::*;
use crate::account::normalize_bsc_address;
use aes_gcm::aead::{rand_core::RngCore, OsRng};
use bip39::Mnemonic;
use serde_json::json;
use zeroize::Zeroizing;

#[derive(Deserialize)]
pub(crate) struct WalletMutation {
    pub(crate) id: String,
    at: String,
    #[serde(flatten)]
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
enum Action {
    Rename {
        name: String,
    },
    Default {},
    Delete {},
    MarkBackedUp {},
    ProvisionBsc {},
    Watch {
        name: String,
        address: String,
        bsc: Option<String>,
    },
    Create {
        name: String,
        words: usize,
    },
    Derive {
        name: String,
        #[serde(rename = "sourceId")]
        source_id: String,
    },
}

impl Snapshot {
    pub(super) fn resolve_name(
        &self,
        name: &str,
        fallback: &str,
        omit: Option<&str>,
    ) -> Result<String, VaultError> {
        let comparable = |n: &str| {
            n.split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase()
        };
        let used: HashSet<_> = self
            .metadata
            .iter()
            .filter(|(id, _)| Some(id.as_str()) != omit)
            .filter_map(|(_, entry)| entry["name"].as_str())
            .map(comparable)
            .collect();
        let requested: String = name.trim().chars().take(20).collect();
        if !requested.is_empty() {
            return if used.contains(&comparable(&requested)) {
                Err(VaultError::DuplicateName)
            } else {
                Ok(requested)
            };
        }
        if fallback.is_empty() {
            return Err(VaultError::InvalidInput);
        }
        (1..=10_000)
            .map(|i| {
                if i == 1 {
                    fallback.to_owned()
                } else {
                    format!("{fallback} {i}")
                }
            })
            .find(|candidate| !used.contains(&comparable(candidate)))
            .ok_or(VaultError::DuplicateName)
    }

    // Construct only the public fields understood by WalletAccount. Never clone
    // nested legacy metadata or its storage reference into a bridge response.
    pub(crate) fn public_metadata(&self) -> Result<String, VaultError> {
        let mut wallets = Vec::with_capacity(self.index.len());
        for id in &self.index {
            let entry = self.metadata.get(id).ok_or(VaultError::Corrupt)?;
            let kind = entry["type"].as_str().ok_or(VaultError::Corrupt)?;
            let watch = match kind {
                "watch_only" => true,
                "mnemonic" | "private_key" => false,
                _ => return Err(VaultError::Corrupt),
            };
            let address = entry["address"]
                .as_str()
                .filter(|a| valid_watch_address(a))
                .ok_or(VaultError::Corrupt)?;
            let mut row = json!({"id":id,"name":entry["name"].as_str().unwrap_or(""),"type":kind,
                "address":address,"isWatchOnly":watch,"isDefault":entry["isDefault"].as_bool().unwrap_or(false),
                "needsBackup":entry["needsBackup"].as_bool().unwrap_or(false),
                "createdAt":entry["createdAt"].as_str().unwrap_or(""),"updatedAt":entry["updatedAt"].as_str().unwrap_or("")});
            if !watch {
                row["encryptedSecretReference"] = json!(format!("wallet.secret.{id}"));
            }
            if kind == "mnemonic" {
                let path = entry["derivationPath"]
                    .as_str()
                    .unwrap_or("m/44'/195'/0'/0/0");
                path_index(path)?;
                row["derivationPath"] = json!(path);
                if let Some(source) = entry["derivationSourceWalletId"].as_str() {
                    row["derivationSourceWalletId"] = json!(source);
                }
            }
            if let Some(bsc) = entry["networkAddresses"]["bsc"].as_str() {
                row["networkAddresses"] = json!({"bsc":normalize_bsc_address(bsc)?});
            }
            wallets.push(row);
        }
        serde_json::to_string(&json!({"wallets":wallets,"activeWalletId":self.active_wallet_id}))
            .map_err(|_| VaultError::Corrupt)
    }

    pub(crate) fn reveal(
        &self,
        id: &str,
        mnemonic_only: bool,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let entry = self.metadata.get(id).ok_or(VaultError::Unavailable)?;
        let kind = entry["type"].as_str();
        if entry["isWatchOnly"].as_bool() != Some(false)
            || !(kind == Some("mnemonic") || (!mnemonic_only && kind == Some("private_key")))
        {
            return Err(VaultError::Unavailable);
        }
        let secret = self.secrets.get(id).ok_or(VaultError::Unavailable)?;
        Ok(Zeroizing::new(secret.0.as_bytes().to_vec()))
    }

    pub(crate) fn mutate(&mut self, req: WalletMutation) -> Result<(), VaultError> {
        let WalletMutation { id, at, action } = req;
        if id.is_empty() || at.is_empty() {
            return Err(VaultError::InvalidInput);
        }
        match action {
            Action::Rename { name } => {
                let name = self.resolve_name(&name, "", Some(&id))?;
                let entry = self.metadata.get_mut(&id).ok_or(VaultError::Unavailable)?;
                entry["name"] = json!(name);
                entry["updatedAt"] = json!(at);
            }
            Action::Default {} => {
                if !self.metadata.contains_key(&id) {
                    return Err(VaultError::Unavailable);
                }
                for (other, entry) in &mut self.metadata {
                    let selected = *other == id;
                    if entry["isDefault"].as_bool() != Some(selected) {
                        entry["isDefault"] = json!(selected);
                        entry["updatedAt"] = json!(at);
                    }
                }
            }
            Action::Delete {} => {
                if self.metadata.remove(&id).is_none() {
                    return Err(VaultError::Unavailable);
                }
                self.secrets.remove(&id);
                self.index.retain(|current| *current != id);
                if self.active_wallet_id.as_deref() == Some(&id) {
                    self.active_wallet_id = None;
                }
                if !self.metadata.values().any(|e| e["isDefault"] == true) {
                    if let Some(first) = self.index.first().and_then(|i| self.metadata.get_mut(i)) {
                        first["isDefault"] = json!(true);
                        first["updatedAt"] = json!(at);
                    }
                }
            }
            Action::MarkBackedUp {} => {
                let entry = self.metadata.get_mut(&id).ok_or(VaultError::Unavailable)?;
                if entry["needsBackup"] == true {
                    entry["needsBackup"] = json!(false);
                    entry["updatedAt"] = json!(at);
                }
            }
            Action::ProvisionBsc {} => {
                let entry = self.metadata.get(&id).ok_or(VaultError::Unavailable)?;
                if entry["isWatchOnly"] == true {
                    normalize_bsc_address(
                        entry["networkAddresses"]["bsc"]
                            .as_str()
                            .ok_or(VaultError::Unavailable)?,
                    )?;
                } else {
                    let bsc = self.account_keys(&id)?.bsc_address();
                    if entry["networkAddresses"]["bsc"]
                        .as_str()
                        .is_some_and(|v| !v.eq_ignore_ascii_case(&bsc))
                    {
                        return Err(VaultError::AddressMismatch);
                    }
                    let entry = self.metadata.get_mut(&id).ok_or(VaultError::Corrupt)?;
                    entry["networkAddresses"]["bsc"] = json!(bsc);
                    entry["updatedAt"] = json!(at);
                }
            }
            Action::Watch { name, address, bsc } => {
                if !valid_watch_address(&address) {
                    return Err(VaultError::InvalidInput);
                }
                self.require_fresh_id(&id)?;
                if self.metadata.values().any(|m| m["address"] == address) {
                    return Err(VaultError::DuplicateAddress);
                }
                let name = self.resolve_name(&name, "Watch-only", None)?;
                let mut entry = json!({"id":id,"name":name,"type":"watch_only","address":address,"isDefault":self.index.is_empty(),
                    "createdAt":at,"updatedAt":at,"needsBackup":false,"isWatchOnly":true});
                if let Some(bsc) = bsc.filter(|s| !s.trim().is_empty()) {
                    entry["networkAddresses"] = json!({"bsc":normalize_bsc_address(&bsc)?});
                }
                self.metadata.insert(id.clone(), entry);
                self.index.push(id);
            }
            Action::Create { name, words } => {
                self.require_fresh_id(&id)?;
                let size = match words {
                    12 => 16,
                    24 => 32,
                    _ => return Err(VaultError::InvalidInput),
                };
                let mut entropy = Zeroizing::new([0u8; 32]);
                OsRng
                    .try_fill_bytes(&mut entropy[..size])
                    .map_err(|_| VaultError::Unavailable)?;
                let phrase = Mnemonic::from_entropy(&entropy[..size])
                    .map_err(|_| VaultError::Unavailable)?;
                let text = Zeroizing::new(phrase.to_string());
                let material = Material::parse(ImportKind::Mnemonic, &text, 0)?;
                let name = self.resolve_name(&name, "My Wallet", None)?;
                self.add(&id, &name, &at, ImportKind::Mnemonic, material, 0)?;
                self.metadata.get_mut(&id).ok_or(VaultError::Corrupt)?["needsBackup"] = json!(true);
            }
            Action::Derive { name, source_id } => {
                self.require_fresh_id(&id)?;
                if self
                    .metadata
                    .get(&source_id)
                    .and_then(|e| e["type"].as_str())
                    != Some("mnemonic")
                {
                    return Err(VaultError::Unavailable);
                }
                let secret = self.secrets.get(&source_id).ok_or(VaultError::Corrupt)?;
                let occupied: HashSet<u32> = self
                    .secrets
                    .iter()
                    .filter(|(_, s)| s.0 == secret.0)
                    .filter_map(|(i, _)| self.metadata.get(i))
                    .map(|m| {
                        m["derivationPath"]
                            .as_str()
                            .map(path_index)
                            .unwrap_or(Ok(0))
                    })
                    .collect::<Result<_, _>>()?;
                let name = self.resolve_name(&name, "My Wallet", None)?;
                for child in (0..=1000).filter(|n| !occupied.contains(n)) {
                    let material = Material::parse(ImportKind::Mnemonic, &secret.0, child)?;
                    if self
                        .metadata
                        .values()
                        .any(|m| m["address"] == material.tron)
                    {
                        continue;
                    }
                    self.add(&id, &name, &at, ImportKind::Mnemonic, material, child)?;
                    self.metadata.get_mut(&id).ok_or(VaultError::Corrupt)?
                        ["derivationSourceWalletId"] = json!(source_id);
                    return Ok(());
                }
                return Err(VaultError::InvalidPath);
            }
        }
        Ok(())
    }

    fn require_fresh_id(&self, id: &str) -> Result<(), VaultError> {
        if self.metadata.contains_key(id) {
            return Err(VaultError::DuplicateAddress);
        }
        Ok(())
    }
}
