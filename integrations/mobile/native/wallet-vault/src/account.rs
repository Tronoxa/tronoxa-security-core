use bip32::{DerivationPath, XPrv};
use k256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use zeroize::Zeroizing;

use crate::{
    import_feedback::{normalize_mnemonic, parse_mnemonic, MAX_INPUT_BYTES},
    TransferNetwork, VaultError,
};

pub(crate) const TRON_PATH: &str = "m/44'/195'/0'/0/";

pub(crate) fn path_index(path: &str) -> Result<u32, VaultError> {
    let suffix = path
        .strip_prefix(TRON_PATH)
        .ok_or(VaultError::InvalidPath)?;
    if suffix.is_empty() || !suffix.bytes().all(|c| c.is_ascii_digit()) {
        return Err(VaultError::InvalidPath);
    }
    suffix
        .parse::<u32>()
        .ok()
        .filter(|n| *n < 1 << 31)
        .ok_or(VaultError::InvalidPath)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ImportKind {
    Mnemonic,
    PrivateKey,
}

pub(crate) struct Material {
    pub(crate) text: Zeroizing<String>,
    pub(crate) tron: String,
    pub(crate) bsc: String,
}

impl Material {
    pub(crate) fn parse(kind: ImportKind, input: &str, child: u32) -> Result<Self, VaultError> {
        let account = AccountKeys::derive(kind, input, child)?;
        Ok(Self {
            tron: account.tron_address(),
            bsc: account.bsc_address(),
            text: account.text,
        })
    }
}

pub(super) struct AccountKeys {
    text: Zeroizing<String>,
    tron: SigningKey,
    bsc: SigningKey,
}

impl AccountKeys {
    pub(super) fn derive(kind: ImportKind, input: &str, child: u32) -> Result<Self, VaultError> {
        if input.len() > MAX_INPUT_BYTES || child >= 1 << 31 {
            return Err(VaultError::InvalidInput);
        }
        match kind {
            ImportKind::Mnemonic => {
                let text = normalize_mnemonic(input);
                let phrase = parse_mnemonic(&text)?;
                let seed = Zeroizing::new(phrase.to_seed_normalized(""));
                let derive = |coin: u32| {
                    let path: DerivationPath = format!("m/44'/{coin}'/0'/0/{child}")
                        .parse()
                        .map_err(|_| VaultError::InvalidPath)?;
                    XPrv::derive_from_path(&seed[..], &path)
                        .map(|node| node.private_key().clone())
                        .map_err(|_| VaultError::InvalidInput)
                };
                let tron = derive(195)?;
                let bsc = derive(60)?;
                Ok(Self { text, tron, bsc })
            }
            ImportKind::PrivateKey => {
                if child != 0 {
                    return Err(VaultError::InvalidPath);
                }
                let input = input.trim();
                let text = input.strip_prefix("0x").unwrap_or(input);
                let mut bytes = Zeroizing::new([0u8; 32]);
                hex::decode_to_slice(text, &mut *bytes).map_err(|_| VaultError::InvalidInput)?;
                let key =
                    SigningKey::from_slice(&bytes[..]).map_err(|_| VaultError::InvalidInput)?;
                Ok(Self {
                    text: Zeroizing::new(text.to_owned()),
                    tron: key.clone(),
                    bsc: key,
                })
            }
        }
    }

    pub(super) fn tron_address(&self) -> String {
        tron_address(&self.tron)
    }

    pub(super) fn bsc_address(&self) -> String {
        bsc_address(&self.bsc)
    }

    pub(super) fn sign_reviewed(
        &self,
        network: TransferNetwork,
        payload: crate::transaction_review::SigningPayload<'_>,
    ) -> Result<[u8; 65], VaultError> {
        use crate::transaction_review::SigningPayload;
        let (key, hash) = match payload {
            SigningPayload::Transaction(bytes) if network.is_tron() => {
                (&self.tron, Sha256::digest(bytes))
            }
            SigningPayload::Transaction(bytes) => (&self.bsc, Keccak256::digest(bytes)),
            SigningPayload::Sponsorship(message) if network.is_tron() => {
                let mut digest = Keccak256::new();
                digest.update(b"\x19TRON Signed Message:\n");
                digest.update(message.len().to_string().as_bytes());
                digest.update(message.as_bytes());
                (&self.tron, digest.finalize())
            }
            SigningPayload::Sponsorship(_) => return Err(VaultError::InvalidInput),
        };
        let (signature, recovery) = key
            .sign_prehash_recoverable(&hash)
            .map_err(|_| VaultError::Unavailable)?;
        if recovery.is_x_reduced() {
            return Err(VaultError::Unavailable);
        }
        let mut bytes = [0u8; 65];
        bytes[..64].copy_from_slice(&signature.to_bytes());
        bytes[64] = recovery.to_byte() + if network.is_tron() { 27 } else { 0 };
        Ok(bytes)
    }
}

fn evm_payload(key: &SigningKey) -> [u8; 20] {
    let point = key.verifying_key().to_encoded_point(false);
    let hash = Keccak256::digest(&point.as_bytes()[1..]);
    hash[12..].try_into().expect("fixed width")
}

fn tron_address(key: &SigningKey) -> String {
    let mut checked = [0u8; 25];
    checked[0] = 0x41;
    checked[1..21].copy_from_slice(&evm_payload(key));
    let checksum = Sha256::digest(Sha256::digest(&checked[..21]));
    checked[21..].copy_from_slice(&checksum[..4]);
    bs58::encode(checked).into_string()
}

pub(crate) fn valid_watch_address(value: &str) -> bool {
    // TronWeb.isAddress also accepts the network-prefixed hex payload; the
    // shipped watch-only form stores whichever spelling the user entered.
    if value.len() == 42 {
        return value.starts_with("41") && value.bytes().all(|c| c.is_ascii_hexdigit());
    }
    if value.len() != 34 {
        return false;
    }
    let mut bytes = [0; 25];
    if bs58::decode(value).onto(&mut bytes[..]) != Ok(25) || bytes[0] != 0x41 {
        return false;
    }
    let digest = Sha256::digest(Sha256::digest(&bytes[..21]));
    bytes[21..] == digest[..4]
}

fn bsc_address(key: &SigningKey) -> String {
    let lower = hex::encode(evm_payload(key));
    checksum_bsc_address(&lower)
}

pub(super) fn normalize_bsc_address(address: &str) -> Result<String, VaultError> {
    let raw = address.trim().strip_prefix("0x").unwrap_or(address.trim());
    if raw.len() != 40 || !raw.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(VaultError::InvalidInput);
    }
    let canonical = checksum_bsc_address(&raw.to_ascii_lowercase());
    if raw.bytes().any(|c| c.is_ascii_uppercase())
        && raw.bytes().any(|c| c.is_ascii_lowercase())
        && &canonical[2..] != raw
    {
        return Err(VaultError::InvalidInput);
    }
    Ok(canonical)
}

fn checksum_bsc_address(lower: &str) -> String {
    let hash = Keccak256::digest(lower.as_bytes());
    let mut checksum = String::from("0x");
    for (i, byte) in lower.bytes().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 15
        };
        checksum.push(if nibble >= 8 {
            byte.to_ascii_uppercase()
        } else {
            byte
        } as char);
    }
    checksum
}
