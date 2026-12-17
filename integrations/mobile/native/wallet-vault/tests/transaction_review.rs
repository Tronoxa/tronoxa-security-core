use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use tempfile::tempdir;
use tronoxa_wallet_vault::{
    DecodedTransfer, ImportDraft, ImportKind, NativeTransactionReview, NativeTransferDecoder,
    NativeVault, TransferNetwork, VaultError,
};

const WORDS: &str = "test test test test test test test test test test test junk";
const OWNER: &str = "TB7mhtkvfhsRBRhe5FuRa4tFXSEyGDe4eA";
const BSC: &str = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
// Independent outputs from the app's TronWeb transaction encoder/signer and
// ethers Transaction.unsignedSerialized/SigningKey.sign, account index 2.
const TRX_RAW: &str = "0A0212342208112233445566778840E0A499FFBC315A67080112630A2D747970652E676F6F676C65617069732E636F6D2F70726F746F636F6C2E5472616E73666572436F6E747261637412320A15410C96C0E10BB5E7E7EDACF82AD00E3D60790351DA1215417E5F4552091A69125D5DFCB7B8C2659029395BDF18C0C4077080D095FFBC31";
const LEGACY: &str =
    "e707843b9aca00825208947e5f4552091a69125d5dfcb7b8c2659029395bdf84075bcd1580388080";
const TYPED: &str =
    "02ea3807830f4240843b9aca00825208947e5f4552091a69125d5dfcb7b8c2659029395bdf84075bcd1580c0";
const TRON_SIG: &str = "562d188b81701189f382fb28c9c4f87a89e6c83df9cce5accd77b6d00033be180c988852ff8dcc64f971045227e44a97635080131140d12be22ef59de86da0fe1b";
const LEGACY_SIG: &str = "53cacf92bf2405594155d8da50331aefd939e4721c0bb776bd9485257c3b1d60770ac07ebd22017dda5ed855a9d3e3ef05a86a51f8ac2fe1d939b1ed4125b77d01";
const TYPED_SIG: &str = "900b47b2cc8a60d63bf34b1be03aaebe4d3e5801553a95c794674f3bb0c437c9019507ff38e2b70fa3b72df58cc4566cc1a7b014c1c3f46a01a6b3e1ae7facf300";
const TRON_PUBLIC: &str = "03c86b9ec1fb63bd8dc2ce65c666f98ef986a9d1b476f8be37d334431c0be784fa";
const BSC_PUBLIC: &str = "039d9031e97dd78ff8c15aa86939de9b1e791066a0224e331bc962a2099a7b1f04";

// Test-only substitute for the future store-owned transaction decoder/UI.
// It accepts only these exact unsigned vectors, never unknown wire encodings.
struct FixtureDecoder;
impl NativeTransferDecoder for FixtureDecoder {
    type Display = u64;
    fn decode(&self, unsigned: &[u8]) -> Result<DecodedTransfer<Self::Display>, VaultError> {
        if unsigned == hex::decode(TRX_RAW).unwrap() {
            return Ok(DecodedTransfer {
                network: TransferNetwork::TronMainnet,
                tron_owner: Some(OWNER.to_owned()),
                tron_permission_id: 0,
                display: 123456,
            });
        }
        if unsigned == hex::decode(LEGACY).unwrap() || unsigned == hex::decode(TYPED).unwrap() {
            return Ok(DecodedTransfer {
                network: TransferNetwork::BscMainnet,
                tron_owner: None,
                tron_permission_id: 0,
                display: 123456789,
            });
        }
        Err(VaultError::InvalidInput)
    }
}

fn install_account(vault: &NativeVault) {
    let mut draft = ImportDraft::new(ImportKind::Mnemonic);
    draft.edit(WORDS).unwrap();
    let preview = draft.preview(2).unwrap();
    vault
        .import(&mut draft, &preview, "account", "Wallet", "2026-01-01")
        .unwrap();
}

#[test]
fn confirmed_signatures_match_tronweb_and_ethers_and_recover_the_approved_keys() {
    let directory = tempdir().unwrap();
    let vault = NativeVault::new(directory.path(), [7; 32]);
    vault.initialize_empty().unwrap();
    install_account(&vault);
    for (raw, expected, public, network, sender) in [
        (
            TRX_RAW,
            TRON_SIG,
            TRON_PUBLIC,
            TransferNetwork::TronMainnet,
            OWNER,
        ),
        (
            LEGACY,
            LEGACY_SIG,
            BSC_PUBLIC,
            TransferNetwork::BscMainnet,
            BSC,
        ),
        (
            TYPED,
            TYPED_SIG,
            BSC_PUBLIC,
            TransferNetwork::BscMainnet,
            BSC,
        ),
    ] {
        let mut bytes = hex::decode(raw).unwrap();
        let (hash, base) = match network {
            TransferNetwork::TronMainnet => (Sha256::digest(&bytes), 27),
            _ => (Keccak256::digest(&bytes), 0),
        };
        let mut review =
            NativeTransactionReview::prepare(&FixtureDecoder, "account", network, sender, &bytes)
                .unwrap();
        bytes.fill(0);
        assert_eq!(review.network(), network);
        assert_eq!(review.sender(), sender);
        assert_eq!(
            *review.display(),
            if base == 27 { 123456 } else { 123456789 }
        );
        let signed = review.confirm(&vault).unwrap();
        assert_eq!(hex::encode(signed), expected);
        let recovered = VerifyingKey::recover_from_prehash(
            &hash,
            &Signature::from_slice(&signed[..64]).unwrap(),
            RecoveryId::from_byte(signed[64] - base).unwrap(),
        )
        .unwrap();
        assert_eq!(
            hex::encode(recovered.to_encoded_point(true).as_bytes()),
            public
        );
        assert_eq!(review.confirm(&vault), Err(VaultError::StaleDraft));
    }
}

#[test]
fn invalid_bytes_network_wallet_and_cancelled_approvals_cannot_sign() {
    let dir = tempdir().unwrap();
    let vault = NativeVault::new(dir.path(), [5; 32]);
    vault.initialize_empty().unwrap();
    install_account(&vault);
    let bytes = hex::decode(LEGACY).unwrap();
    let prepare = |id: &str, network, sender: &str, input: &[u8]| {
        NativeTransactionReview::prepare(&FixtureDecoder, id, network, sender, input)
    };
    for input in [
        vec![],
        vec![1],
        [bytes.clone(), vec![0]].concat(),
        hex::decode(LEGACY_SIG).unwrap(),
    ] {
        assert!(prepare("account", TransferNetwork::BscMainnet, BSC, &input).is_err());
    }
    assert!(prepare("account", TransferNetwork::BscTestnet, BSC, &bytes).is_err());
    assert!(prepare(
        "account",
        TransferNetwork::TronMainnet,
        BSC,
        &hex::decode(TRX_RAW).unwrap()
    )
    .is_err());
    let mut wrong = prepare("other", TransferNetwork::BscMainnet, BSC, &bytes).unwrap();
    assert_eq!(wrong.confirm(&vault), Err(VaultError::Unavailable));
    assert_eq!(wrong.confirm(&vault), Err(VaultError::StaleDraft));
    let mut address = prepare(
        "account",
        TransferNetwork::BscMainnet,
        "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
        &bytes,
    )
    .unwrap();
    assert_eq!(address.confirm(&vault), Err(VaultError::AddressMismatch));
    let mut cancelled = prepare("account", TransferNetwork::BscMainnet, BSC, &bytes).unwrap();
    cancelled.cancel();
    assert_eq!(cancelled.confirm(&vault), Err(VaultError::StaleDraft));

    let watch_dir = tempdir().unwrap();
    let watch = NativeVault::new(watch_dir.path(), [6; 32]);
    let source = serde_json::json!({
        "version": 2, "index": ["account"], "activeWalletId": "account", "secrets": {},
        "metadata":{"account":{"id":"account","type":"watch_only","isWatchOnly":true,"address":OWNER}}
    });
    watch
        .migrate_snapshot(&serde_json::to_vec(&source).unwrap())
        .unwrap();
    let mut review = prepare(
        "account",
        TransferNetwork::TronMainnet,
        OWNER,
        &hex::decode(TRX_RAW).unwrap(),
    )
    .unwrap();
    assert_eq!(review.confirm(&watch), Err(VaultError::Unavailable));
}
