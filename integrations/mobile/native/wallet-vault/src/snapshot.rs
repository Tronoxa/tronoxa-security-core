use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::account::{
    path_index, valid_watch_address, AccountKeys, ImportKind, Material, TRON_PATH,
};
use crate::{TransferNetwork, VaultError};
mod operations;
pub(crate) use operations::WalletMutation;

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub(crate) struct Secret(String);

impl Secret {
    pub(super) fn matches_bytes(&self, bytes: &[u8]) -> bool {
        self.0.as_bytes() == bytes
    }
}

pub(crate) type Secrets = BTreeMap<String, Secret>;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Snapshot {
    version: u8,
    index: Vec<String>,
    #[serde(deserialize_with = "Option::<String>::deserialize")]
    active_wallet_id: Option<String>,
    metadata: BTreeMap<String, Value>,
    secrets: Secrets,
}

impl Snapshot {
    pub(crate) fn empty() -> Self {
        Self {
            version: 2,
            index: Vec::new(),
            active_wallet_id: None,
            metadata: BTreeMap::new(),
            secrets: BTreeMap::new(),
        }
    }

    // v2 wrote secret and metadata in separate commits. Preserve a secret
    // whose metadata write was interrupted outside the usable account map.
    pub(crate) fn separate_unindexed_secrets(&mut self) -> Secrets {
        let (accounts, unindexed) = std::mem::take(&mut self.secrets)
            .into_iter()
            .partition(|(id, _)| self.metadata.contains_key(id));
        self.secrets = accounts;
        unindexed
    }

    pub(crate) fn verify_index(&self) -> Result<(), VaultError> {
        if self.version != 2 || self.index.len() != self.metadata.len() {
            return Err(VaultError::Corrupt);
        }
        let mut indexed = HashSet::new();
        for id in &self.index {
            let entry = self.metadata.get(id).ok_or(VaultError::Corrupt)?;
            if id.is_empty() || !indexed.insert(id) || entry["id"].as_str() != Some(id) {
                return Err(VaultError::Corrupt);
            }
        }
        if self
            .active_wallet_id
            .as_ref()
            .is_some_and(|id| !indexed.contains(id))
        {
            return Err(VaultError::Corrupt);
        }
        Ok(())
    }

    pub(crate) fn verify(&self) -> Result<(), VaultError> {
        self.verify_index()?;
        let mut signing_accounts = 0;
        for (id, entry) in &self.metadata {
            let kind = match (entry["type"].as_str(), entry["isWatchOnly"].as_bool()) {
                (Some("watch_only"), Some(true)) => {
                    if self.secrets.contains_key(id)
                        || !entry["address"].as_str().is_some_and(valid_watch_address)
                    {
                        return Err(VaultError::Corrupt);
                    }
                    continue;
                }
                (Some("mnemonic"), Some(false)) => ImportKind::Mnemonic,
                (Some("private_key"), Some(false)) => ImportKind::PrivateKey,
                _ => return Err(VaultError::Corrupt),
            };
            let index = match entry.get("derivationPath") {
                None => 0,
                Some(path) => path_index(path.as_str().ok_or(VaultError::Corrupt)?)?,
            };
            let secret = self.secrets.get(id).ok_or(VaultError::Corrupt)?;
            let derived = Material::parse(kind, &secret.0, index)?;
            if entry["address"].as_str() != Some(&derived.tron) {
                return Err(VaultError::AddressMismatch);
            }
            if let Some(address) = entry["networkAddresses"].get("bsc") {
                if !address
                    .as_str()
                    .is_some_and(|v| v.eq_ignore_ascii_case(&derived.bsc))
                {
                    return Err(VaultError::AddressMismatch);
                }
            }
            signing_accounts += 1;
        }
        if self.secrets.len() != signing_accounts {
            return Err(VaultError::Corrupt);
        }
        Ok(())
    }

    pub(crate) fn add(
        &mut self,
        id: &str,
        name: &str,
        time: &str,
        kind: ImportKind,
        material: Material,
        child: u32,
    ) -> Result<(), VaultError> {
        if id.is_empty() || time.is_empty() {
            return Err(VaultError::InvalidInput);
        }
        if let Some(old) = self.metadata.get(id) {
            // Only a retry of this exact import can reuse the receipt.
            let same_secret = self.secrets.get(id).is_some_and(|s| s.0 == *material.text);
            let requested: String = name.trim().chars().take(20).collect();
            let same_name = requested.is_empty() || old["name"].as_str() == Some(&requested);
            if old["address"].as_str() == Some(&material.tron) && same_secret && same_name {
                return Ok(());
            }
            return Err(VaultError::DuplicateAddress);
        }
        if self
            .metadata
            .values()
            .any(|w| w["address"].as_str() == Some(&material.tron))
        {
            return Err(VaultError::DuplicateAddress);
        }
        let name = self.resolve_name(name, "Imported", None)?;
        let mut meta = serde_json::json!({
            "id": id, "name": name, "type": if kind == ImportKind::Mnemonic { "mnemonic" } else { "private_key" },
            "address": material.tron, "networkAddresses": { "bsc": material.bsc },
            "createdAt": time, "updatedAt": time, "isDefault": self.index.is_empty(),
            "isWatchOnly": false, "needsBackup": false, "encryptedSecretReference": format!("wallet.secret.{id}"),
        });
        if kind == ImportKind::Mnemonic {
            meta["derivationPath"] = Value::String(format!("{TRON_PATH}{child}"));
        }
        self.metadata.insert(id.into(), meta);
        self.index.push(id.into());
        self.secrets
            .insert(id.into(), Secret(material.text.to_string()));
        Ok(())
    }

    pub(crate) fn count(&self) -> usize {
        self.index.len()
    }

    pub(crate) fn catalog_json(&self) -> Result<String, VaultError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Catalog<'a> {
            wallet_ids: &'a [String],
            active_wallet_id: Option<&'a str>,
        }
        serde_json::to_string(&Catalog {
            wallet_ids: &self.index,
            active_wallet_id: self.active_wallet_id.as_deref(),
        })
        .map_err(|_| VaultError::Corrupt)
    }

    fn account_keys(&self, id: &str) -> Result<AccountKeys, VaultError> {
        let meta = self.metadata.get(id).ok_or(VaultError::Unavailable)?;
        if meta["id"].as_str() != Some(id) || meta["isWatchOnly"].as_bool() != Some(false) {
            return Err(VaultError::Unavailable);
        }
        let kind = match meta["type"].as_str() {
            Some("mnemonic") => ImportKind::Mnemonic,
            Some("private_key") => ImportKind::PrivateKey,
            _ => return Err(VaultError::Corrupt),
        };
        let child = match meta.get("derivationPath") {
            Some(path) => path_index(path.as_str().ok_or(VaultError::Corrupt)?)?,
            None => 0,
        };
        let secret = self.secrets.get(id).ok_or(VaultError::Unavailable)?;
        let keys = AccountKeys::derive(kind, &secret.0, child)?;
        if Some(keys.tron_address().as_str()) != meta["address"].as_str() {
            return Err(VaultError::AddressMismatch);
        }
        Ok(keys)
    }

    pub(super) fn signer(
        &self,
        id: &str,
        network: TransferNetwork,
    ) -> Result<(String, String), VaultError> {
        let tron = self.active_tron_address(id)?;
        let entry = self.metadata.get(id).ok_or(VaultError::Unavailable)?;
        let kind = entry["type"]
            .as_str()
            .filter(|s| matches!(*s, "mnemonic" | "private_key"))
            .ok_or(VaultError::Unavailable)?;
        if entry["isWatchOnly"].as_bool() != Some(false) {
            return Err(VaultError::Unavailable);
        }
        let address = if network.is_tron() {
            tron.to_owned()
        } else {
            crate::account::normalize_bsc_address(
                entry["networkAddresses"]["bsc"]
                    .as_str()
                    .ok_or(VaultError::Unavailable)?,
            )?
        };
        Ok((address, kind.to_owned()))
    }

    pub(crate) fn sign_reviewed(
        &self,
        id: &str,
        network: TransferNetwork,
        sender: &str,
        payload: crate::transaction_review::SigningPayload<'_>,
    ) -> Result<[u8; 65], VaultError> {
        let (expected, _) = self.signer(id, network)?;
        let keys = self.account_keys(id)?;
        if (network.is_tron() && expected != sender)
            || (!network.is_tron()
                && (!expected.eq_ignore_ascii_case(sender)
                    || !keys.bsc_address().eq_ignore_ascii_case(sender)))
        {
            return Err(VaultError::AddressMismatch);
        }
        keys.sign_reviewed(network, payload)
    }

    pub(super) fn secret_matches(&self, id: &str, bytes: &[u8]) -> bool {
        self.secrets.get(id).is_some_and(|s| s.matches_bytes(bytes))
    }

    pub(super) fn clear_active(&mut self) {
        self.active_wallet_id = None;
    }

    pub(crate) fn activate(&mut self, id: &str) -> Result<(), VaultError> {
        if !self.metadata.contains_key(id) {
            return Err(VaultError::Unavailable);
        }
        self.active_wallet_id = Some(id.to_owned());
        Ok(())
    }

    pub(crate) fn active_tron_address(&self, expected_id: &str) -> Result<&str, VaultError> {
        if self.active_wallet_id.as_deref() != Some(expected_id) {
            return Err(VaultError::Unavailable);
        }
        self.metadata
            .get(expected_id)
            .and_then(|wallet| wallet.get("address"))
            .and_then(Value::as_str)
            .filter(|address| valid_watch_address(address))
            .ok_or(VaultError::Corrupt)
    }
}
