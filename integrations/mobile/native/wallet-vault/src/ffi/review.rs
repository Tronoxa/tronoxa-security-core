use super::*;
use crate::{
    account::valid_watch_address, transaction_review::SigningPayload, DecodedTransfer,
    NativeTransactionReview, NativeTransferDecoder, TransferNetwork,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

const SPONSOR_DOMAIN: &str = "TRONOXA/free-energy/one-USDT-transfer/v1";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Sponsorship {
    wallet_id: String,
    wallet_type: String,
    user_wallet_address: String,
    usdt_recipient: String,
    usdt_amount: String,
    installation_id: String,
    request_id: String,
    network: String,
    expires_at: u64,
}

fn now_ms() -> Result<u64, VaultError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Unavailable)?
        .as_millis()
        .try_into()
        .map_err(|_| VaultError::Unavailable)
}

fn valid_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn positive_decimal(value: &str) -> bool {
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    !whole.is_empty()
        && whole.len() <= 18
        && (whole == "0" || !whole.starts_with('0'))
        && whole.bytes().all(|b| b.is_ascii_digit())
        && fraction.len() <= 18
        && (!value.contains('.') || !fraction.is_empty())
        && fraction.bytes().all(|b| b.is_ascii_digit())
        && value.bytes().any(|b| matches!(b, b'1'..=b'9'))
}

struct ChainDecoder(TransferNetwork);
impl NativeTransferDecoder for ChainDecoder {
    type Display = String;
    fn decode(&self, unsigned: &[u8]) -> Result<DecodedTransfer<String>, VaultError> {
        crate::wire_review::decode_transaction(self.0, unsigned)
    }

    fn reviews_external_owner(&self) -> bool {
        self.0.is_tron()
    }
}

enum Approval {
    Transaction(NativeTransactionReview<String>),
    Sponsorship {
        wallet: String,
        network: TransferNetwork,
        signer: String,
        message: String,
        expires: u64,
    },
}

pub(crate) struct TvReview {
    directory: String,
    approval: Option<Approval>,
}

fn network_from_code(code: u32) -> Result<TransferNetwork, VaultError> {
    match code {
        0 => Ok(TransferNetwork::TronMainnet),
        1 => Ok(TransferNetwork::BscMainnet),
        2 => Ok(TransferNetwork::BscTestnet),
        3 => Ok(TransferNetwork::TronNile),
        4 => Ok(TransferNetwork::TronShasta),
        _ => Err(VaultError::InvalidInput),
    }
}

fn prepare_sponsorship(
    id: &str,
    kind: &str,
    network: TransferNetwork,
    signer: &str,
    bytes: &[u8],
    now: u64,
) -> Result<(Approval, Value), VaultError> {
    let req: Sponsorship = serde_json::from_slice(bytes).map_err(|_| VaultError::InvalidInput)?;
    if !network.is_tron()
        || req.network != network.label()
        || req.wallet_id != id
        || req.wallet_type != kind
        || !valid_uuid(&req.installation_id)
        || !valid_uuid(&req.request_id)
        || !valid_uuid(id)
        || !valid_watch_address(&req.user_wallet_address)
        || !valid_watch_address(&req.usdt_recipient)
        || req.user_wallet_address.len() != 34
        || req.usdt_recipient.len() != 34
        || !positive_decimal(&req.usdt_amount)
        || req.expires_at <= now
        || req.expires_at > now.saturating_add(120_000)
    {
        return Err(VaultError::InvalidInput);
    }
    let message = json!([
        SPONSOR_DOMAIN,
        req.network,
        req.installation_id,
        id,
        kind,
        req.user_wallet_address,
        req.usdt_recipient,
        req.usdt_amount,
        req.request_id,
        req.expires_at
    ])
    .to_string();
    let display = json!({"kind":"freeEnergySponsorship","domain":SPONSOR_DOMAIN,"walletType":kind,
        "owner":req.user_wallet_address,"recipient":req.usdt_recipient,"amount":req.usdt_amount,
        "asset":"USDT","installationId":req.installation_id,"requestId":req.request_id,"expiresAt":req.expires_at});
    Ok((
        Approval::Sponsorship {
            wallet: id.to_owned(),
            network,
            signer: signer.to_owned(),
            message,
            expires: req.expires_at,
        },
        display,
    ))
}

unsafe fn prepare_result(
    out: *mut *mut TvReview,
    display: *mut *mut c_char,
    operation: impl FnOnce() -> Result<(TvReview, Value), VaultError>,
) -> i32 {
    status((|| {
        if !out.is_null() {
            out.write(ptr::null_mut());
        }
        if !display.is_null() {
            display.write(ptr::null_mut());
        }
        if out.is_null() || display.is_null() {
            return Err(VaultError::InvalidInput);
        }
        let (approval, mut model) = operation()?;
        // Build both native displays here, from the same decoded operation as the frozen handle.
        model["presentation"] = crate::review_presentation::presentation(&model)?;
        let json = CString::new(model.to_string()).map_err(|_| VaultError::Corrupt)?;
        out.write(Box::into_raw(Box::new(approval)));
        display.write(json.into_raw());
        Ok(())
    })())
}

#[no_mangle]
pub(crate) unsafe extern "C" fn tv_review_prepare(
    directory: *const c_char,
    key: *const u8,
    id: *const u8,
    id_len: usize,
    network: u32,
    bytes: *const u8,
    len: usize,
    out: *mut *mut TvReview,
    display: *mut *mut c_char,
) -> i32 {
    prepare_result(out, display, || {
        let id = wallet_id(id, id_len)?;
        let network = network_from_code(network)?;
        let (signer, _) = store(directory, key)?.signer(id, network)?;
        let native = NativeTransactionReview::prepare(
            &ChainDecoder(network),
            id,
            network,
            &signer,
            bounded_input(bytes, len, 1 << 20)?,
        )?;
        let mut operation: Value =
            serde_json::from_str(native.display()).map_err(|_| VaultError::Corrupt)?;
        if !operation.is_object() {
            return Err(VaultError::Corrupt);
        }
        if network.is_tron() {
            let owner = operation["owner"].as_str().ok_or(VaultError::Corrupt)?;
            if operation["permissionId"].as_u64().is_none() {
                return Err(VaultError::Corrupt);
            }
            if owner != signer {
                operation["signingMode"] = json!("externalAccountPermission");
                operation["signingAddress"] = json!(signer);
            }
        }
        let model =
            json!({"walletId":id,"network":network.label(),"signer":signer,"operation":operation});
        Ok((
            TvReview {
                directory: text(directory)?.to_owned(),
                approval: Some(Approval::Transaction(native)),
            },
            model,
        ))
    })
}

#[no_mangle]
pub(crate) unsafe extern "C" fn tv_sponsorship_prepare(
    directory: *const c_char,
    key: *const u8,
    id: *const u8,
    id_len: usize,
    network: u32,
    bytes: *const u8,
    len: usize,
    out: *mut *mut TvReview,
    display: *mut *mut c_char,
) -> i32 {
    prepare_result(out, display, || {
        let id = wallet_id(id, id_len)?;
        let network = network_from_code(network)?;
        let (signer, kind) = store(directory, key)?.signer(id, network)?;
        let (approval, operation) = prepare_sponsorship(
            id,
            &kind,
            network,
            &signer,
            bounded_input(bytes, len, 8192)?,
            now_ms()?,
        )?;
        let model =
            json!({"walletId":id,"network":network.label(),"signer":signer,"operation":operation});
        Ok((
            TvReview {
                directory: text(directory)?.to_owned(),
                approval: Some(approval),
            },
            model,
        ))
    })
}

#[no_mangle]
pub(crate) unsafe extern "C" fn tv_review_confirm(
    review: *mut TvReview,
    directory: *const c_char,
    key: *const u8,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    status((|| {
        let valid_output = !out.is_null() && capacity > 0 && capacity <= isize::MAX as usize;
        if valid_output {
            ptr::write_bytes(out, 0, capacity);
        }
        let review = review.as_mut().ok_or(VaultError::InvalidInput)?;
        let approval = review.approval.take();
        if !valid_output || capacity < 65 {
            return Err(VaultError::InvalidInput);
        }
        let approval = approval.ok_or(VaultError::StaleDraft)?;
        if text(directory)? != review.directory {
            return Err(VaultError::StaleDraft);
        }
        let vault = store(directory, key)?;
        let sig = match approval {
            Approval::Transaction(mut r) => r.confirm(&vault)?,
            Approval::Sponsorship {
                wallet,
                network,
                signer,
                message,
                expires,
            } => {
                if expires <= now_ms()? {
                    return Err(VaultError::StaleDraft);
                }
                vault.sign_reviewed(
                    &wallet,
                    network,
                    &signer,
                    SigningPayload::Sponsorship(&message),
                )?
            }
        };
        ptr::copy_nonoverlapping(sig.as_ptr(), out, sig.len());
        Ok(())
    })())
}

#[no_mangle]
pub(crate) unsafe extern "C" fn tv_review_free(review: *mut TvReview) {
    if !review.is_null() {
        drop(Box::from_raw(review));
    }
}

#[cfg(test)]
mod tests;
