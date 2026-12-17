//! Review data is decoded from the same unsigned bytes retained by NativeTransactionReview.
#[path = "tron_wire.rs"]
mod proto;
#[cfg(test)]
#[path = "wire_review_tests.rs"]
mod tests;

use alloy_rlp::{Header, PayloadView};
use ethabi::{ethereum_types::U256, ParamType, Token};
use prost::Message;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

use crate::{DecodedTransfer, TransferNetwork, VaultError};
use VaultError::InvalidInput;

type Result<T> = std::result::Result<T, VaultError>;

pub(crate) fn decode_transaction(
    network: TransferNetwork,
    unsigned: &[u8],
) -> Result<DecodedTransfer<String>> {
    if unsigned.is_empty() || unsigned.len() > 128 * 1024 {
        return Err(InvalidInput);
    }
    match network {
        TransferNetwork::BscMainnet | TransferNetwork::BscTestnet => decode_bsc(network, unsigned),
        _ => decode_tron(network, unsigned),
    }
}

fn protobuf<T: Message + Default>(wire: &[u8]) -> Result<T> {
    let value = T::decode(wire).map_err(|_| InvalidInput)?;
    // In particular, reject unknown/duplicate fields that are absent from the displayed operation.
    if value.encode_to_vec() != wire {
        return Err(InvalidInput);
    }
    Ok(value)
}

fn tron_address(bytes: &[u8]) -> Result<String> {
    if bytes.len() != 21 || bytes[0] != 0x41 {
        return Err(InvalidInput);
    }
    let mut checked = bytes.to_vec();
    checked.extend_from_slice(&Sha256::digest(Sha256::digest(bytes))[..4]);
    Ok(bs58::encode(checked).into_string())
}

fn address20(bytes: &[u8], tron: bool) -> Result<String> {
    if bytes.len() != 20 {
        return Err(InvalidInput);
    }
    if tron {
        let mut addr = vec![0x41];
        addr.extend_from_slice(bytes);
        tron_address(&addr)
    } else {
        Ok(format!("0x{}", hex::encode(bytes)))
    }
}

fn resource(value: i32) -> Result<&'static str> {
    match value {
        0 => Ok("Bandwidth"),
        1 => Ok("Energy"),
        _ => Err(InvalidInput),
    }
}

fn positive(value: i64) -> Result<String> {
    if value <= 0 {
        return Err(InvalidInput);
    }
    Ok(value.to_string())
}

fn permissions(p: &proto::Permission, kind: i32) -> Result<Value> {
    if p.kind != kind
        || p.id < 0
        || p.parent != 0
        || p.keys.is_empty()
        || (kind == 2 && p.operations.len() != 32)
        || p.name.chars().any(char::is_control)
    {
        return Err(InvalidInput);
    }
    let keys: Result<Vec<_>> = p
        .keys
        .iter()
        .map(|k| {
            Ok(json!({
                "address": tron_address(&k.address)?, "weight": positive(k.weight)?
            }))
        })
        .collect();
    Ok(
        json!({"type":kind,"id":p.id,"name":p.name,"threshold":positive(p.threshold)?,
              "operationsBitmap":hex::encode(&p.operations),"keys":keys?}),
    )
}

fn tron_operation(c: &proto::Contract) -> Result<(String, Value)> {
    let param = c.parameter.as_ref().ok_or(InvalidInput)?;
    let wire = param.value.as_slice();
    let (name, owner, fields) = match c.kind {
        1 => {
            let p: proto::Transfer = protobuf(wire)?;
            (
                "TransferContract",
                p.owner,
                json!({"recipient":tron_address(&p.recipient)?, "amountSun":positive(p.amount)?}),
            )
        }
        31 => {
            let p: proto::Trigger = protobuf(wire)?;
            if p.value < 0 {
                return Err(InvalidInput);
            }
            (
                "TriggerSmartContract",
                p.owner,
                json!({"contract":tron_address(&p.target)?,
                "callValueSun":p.value.to_string(), "call":contract_call(&p.data,true)?}),
            )
        }
        54 | 55 => {
            let p: proto::Stake = protobuf(wire)?;
            let name = if c.kind == 54 {
                "FreezeBalanceV2Contract"
            } else {
                "UnfreezeBalanceV2Contract"
            };
            (
                name,
                p.owner,
                json!({"resource":resource(p.resource)?,"amountSun":positive(p.amount)?}),
            )
        }
        57 | 58 => {
            let p: proto::Delegation = protobuf(wire)?;
            if p.lock_period < 0 || (c.kind == 58 && (p.locked || p.lock_period != 0)) {
                return Err(InvalidInput);
            }
            let name = if c.kind == 57 {
                "DelegateResourceContract"
            } else {
                "UnDelegateResourceContract"
            };
            (
                name,
                p.owner,
                json!({"resource":resource(p.resource)?,"amountSun":positive(p.amount)?,
                "receiver":tron_address(&p.receiver)?,"locked":p.locked,"lockPeriod":p.lock_period.to_string()}),
            )
        }
        4 => {
            let p: proto::Votes = protobuf(wire)?;
            let votes: Result<Vec<_>> = p
                .votes
                .iter()
                .map(|v| {
                    Ok(json!({
                        "witness":tron_address(&v.witness)?,"votes":positive(v.count)?
                    }))
                })
                .collect();
            (
                "VoteWitnessContract",
                p.owner,
                json!({"votes":votes?,"support":p.support}),
            )
        }
        13 | 56 | 59 => {
            let p: proto::Owner = protobuf(wire)?;
            let name = match c.kind {
                13 => "WithdrawBalanceContract",
                56 => "WithdrawExpireUnfreezeContract",
                _ => "CancelAllUnfreezeV2Contract",
            };
            (name, p.owner, json!({}))
        }
        46 => {
            let p: proto::PermissionUpdate = protobuf(wire)?;
            let active: Result<Vec<_>> = p.active.iter().map(|a| permissions(a, 2)).collect();
            (
                "AccountPermissionUpdateContract",
                p.owner,
                json!({
                    "ownerPermission":permissions(p.owner_permission.as_ref().ok_or(InvalidInput)?,0)?,
                    "witnessPermission":p.witness.as_ref().map(|w| permissions(w,1)).transpose()?,
                    "activePermissions":active?
                }),
            )
        }
        _ => return Err(InvalidInput),
    };
    if param.type_url != format!("type.googleapis.com/protocol.{name}") {
        return Err(InvalidInput);
    }
    Ok((tron_address(&owner)?, json!({"type":name,"details":fields})))
}

fn decode_tron(network: TransferNetwork, wire: &[u8]) -> Result<DecodedTransfer<String>> {
    let raw: proto::RawTransaction = protobuf(wire)?;
    if raw.contracts.len() != 1
        || raw.ref_bytes.len() != 2
        || raw.ref_hash.len() != 8
        || raw.ref_num < 0
        || raw.fee_limit < 0
        || raw.timestamp <= 0
        || raw.expiration <= raw.timestamp
    {
        return Err(InvalidInput);
    }
    let c = &raw.contracts[0];
    if !(c.permission == 0 || c.permission >= 2) {
        return Err(InvalidInput);
    }
    let (owner, mut display) = tron_operation(c)?;
    display["owner"] = json!(owner);
    display["permissionId"] = json!(c.permission);
    display["feeLimitSun"] = json!(raw.fee_limit.to_string());
    display["expirationMs"] = json!(raw.expiration.to_string());
    if !raw.memo.is_empty() {
        display["memoHex"] = json!(hex::encode(&raw.memo));
    }
    display["referenceBlockBytes"] = json!(hex::encode(&raw.ref_bytes));
    display["referenceBlockHash"] = json!(hex::encode(&raw.ref_hash));
    Ok(DecodedTransfer {
        network,
        tron_owner: Some(owner),
        tron_permission_id: c.permission as u32,
        display: display.to_string(),
    })
}

fn token_display(token: &Token, tron: bool) -> Result<Value> {
    match token {
        Token::Address(addr) => Ok(json!(address20(addr.as_bytes(), tron)?)),
        Token::Uint(v) => Ok(json!(v.to_string())),
        Token::String(s)
            if s.len() <= 128
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) =>
        {
            Ok(json!(s))
        }
        Token::Array(a) | Token::Tuple(a) => a
            .iter()
            .map(|t| token_display(t, tron))
            .collect::<Result<Vec<_>>>()
            .map(Value::Array),
        _ => Err(InvalidInput),
    }
}

fn size_word(data: &[u8], offset: usize) -> Result<usize> {
    let word = data
        .get(offset..)
        .and_then(|rest| rest.get(..32))
        .ok_or(InvalidInput)?;
    if word[..28].iter().any(|n| *n != 0) {
        return Err(InvalidInput);
    }
    Ok(u32::from_be_bytes(word[28..].try_into().map_err(|_| InvalidInput)?) as usize)
}

// Check canonical dynamic tails before ethabi can allocate based on an encoded length.
fn validate_swap_layout(args: &[u8]) -> Result<()> {
    let mut tail = 8 * 32; // four offsets, then the four static swap tuple fields
    for field in 0..4 {
        if size_word(args, field * 32)? != tail {
            return Err(InvalidInput);
        }
        let count = size_word(args, tail)?;
        let head = tail + 32;
        if count > (args.len() - head) / 32 {
            return Err(InvalidInput);
        }
        tail = head + count * 32;
        if field == 1 {
            for index in 0..count {
                if size_word(args, head + index * 32)? != tail - head {
                    return Err(InvalidInput);
                }
                let length = size_word(args, tail)?;
                if length > 128 {
                    return Err(InvalidInput);
                }
                tail += 32 + length.div_ceil(32) * 32;
                if tail > args.len() {
                    return Err(InvalidInput);
                }
            }
        } else if field == 3 {
            for fee in args[head..tail].chunks_exact(32) {
                if fee[..29].iter().any(|n| *n != 0) {
                    return Err(InvalidInput);
                }
            }
        }
    }
    if tail != args.len() {
        return Err(InvalidInput);
    }
    Ok(())
}

fn contract_call(data: &[u8], tron: bool) -> Result<Value> {
    let (selector, args) = data.split_at_checked(4).ok_or(InvalidInput)?;
    let u = ParamType::Uint(256);
    let a = ParamType::Address;
    let array = |t| ParamType::Array(Box::new(t));
    let swap = Keccak256::digest(
        b"swapExactInput(address[],string[],uint256[],uint24[],(uint256,uint256,address,uint256))",
    );
    let (method, types, keys) = if selector == [0xa9, 0x05, 0x9c, 0xbb] {
        ("transfer", vec![a, u], vec!["recipient", "amountBaseUnits"])
    } else if selector == [0x09, 0x5e, 0xa7, 0xb3] {
        ("approve", vec![a, u], vec!["spender", "allowanceBaseUnits"])
    } else if tron && selector == &swap[..4] {
        validate_swap_layout(args)?;
        (
            "swapExactInput",
            vec![
                array(a.clone()),
                array(ParamType::String),
                array(u.clone()),
                array(ParamType::Uint(24)),
                ParamType::Tuple(vec![u.clone(), u.clone(), a, u]),
            ],
            vec!["tokenPath", "pools", "poolLengths", "poolFees", "swap"],
        )
    } else {
        return Err(InvalidInput);
    };
    let tokens = ethabi::decode(&types, args).map_err(|_| InvalidInput)?;
    if ethabi::encode(&tokens) != args {
        return Err(InvalidInput);
    }
    let mut call = json!({"method":method});
    for (key, token) in keys.iter().zip(tokens.iter()) {
        let value = token_display(token, tron)?;
        if *key == "swap" {
            call[*key] = json!({"amountIn":value[0],"minimumOut":value[1],"recipient":value[2],"deadline":value[3]});
        } else {
            call[*key] = value;
        }
    }
    Ok(call)
}

fn rlp_view(wire: &[u8]) -> Result<PayloadView<'_>> {
    let mut rest = wire;
    let value = Header::decode_raw(&mut rest).map_err(|_| InvalidInput)?;
    if !rest.is_empty() {
        return Err(InvalidInput);
    }
    Ok(value)
}
fn list(wire: &[u8]) -> Result<Vec<&[u8]>> {
    match rlp_view(wire)? {
        PayloadView::List(items) => Ok(items),
        _ => Err(InvalidInput),
    }
}
fn bytes(wire: &[u8]) -> Result<&[u8]> {
    match rlp_view(wire)? {
        PayloadView::String(data) => Ok(data),
        _ => Err(InvalidInput),
    }
}
fn number(wire: &[u8]) -> Result<U256> {
    let data = bytes(wire)?;
    if data.len() > 32 || data.first() == Some(&0) {
        return Err(InvalidInput);
    }
    Ok(U256::from_big_endian(data))
}
fn access_list(wire: &[u8]) -> Result<Vec<Value>> {
    list(wire)?
        .into_iter()
        .map(|entry| {
            let fields = list(entry)?;
            let [address, slots] = fields.as_slice() else {
                return Err(InvalidInput);
            };
            let slots = list(slots)?
                .into_iter()
                .map(|s| {
                    let slot = bytes(s)?;
                    if slot.len() != 32 {
                        return Err(InvalidInput);
                    }
                    Ok(format!("0x{}", hex::encode(slot)))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(json!({"address":address20(bytes(address)?,false)?,"storageKeys":slots}))
        })
        .collect()
}

fn decode_bsc(network: TransferNetwork, wire: &[u8]) -> Result<DecodedTransfer<String>> {
    let kind = wire[0];
    let typed = kind == 1 || kind == 2;
    let fields = list(if typed { &wire[1..] } else { wire })?;
    let (chain, nonce, gas_limit, target, value, input, mut display) = match (
        kind,
        fields.as_slice(),
    ) {
        (2, [chain, nonce, priority, max_fee, gas, to, value, input, access]) => {
            let priority = number(priority)?;
            let cap = number(max_fee)?;
            if priority > cap {
                return Err(InvalidInput);
            }
            (
                *chain,
                *nonce,
                *gas,
                *to,
                *value,
                *input,
                json!({"type":"EIP-1559","maxFeePerGasWei":cap.to_string(),
                "priorityFeePerGasWei":priority.to_string(),"accessList":access_list(access)?}),
            )
        }
        (1, [chain, nonce, price, gas, to, value, input, access]) => (
            *chain,
            *nonce,
            *gas,
            *to,
            *value,
            *input,
            json!({"type":"EIP-2930","gasPriceWei":number(price)?.to_string(),"accessList":access_list(access)?}),
        ),
        (0xc0..=0xff, [nonce, price, gas, to, value, input, chain, r, s])
            if bytes(r)?.is_empty() && bytes(s)?.is_empty() =>
        {
            (
                *chain,
                *nonce,
                *gas,
                *to,
                *value,
                *input,
                json!({"type":"EIP-155","gasPriceWei":number(price)?.to_string()}),
            )
        }
        _ => return Err(InvalidInput),
    };
    let chain_id = if network == TransferNetwork::BscMainnet {
        56
    } else {
        97
    };
    if number(chain)? != U256::from(chain_id) || number(gas_limit)?.is_zero() {
        return Err(InvalidInput);
    }
    display["chainId"] = json!(chain_id);
    display["nonce"] = json!(number(nonce)?.to_string());
    display["gasLimit"] = json!(number(gas_limit)?.to_string());
    display["to"] = json!(address20(bytes(target)?, false)?);
    display["valueWei"] = json!(number(value)?.to_string());
    let data = bytes(input)?;
    if !data.is_empty() {
        display["contractCall"] = contract_call(data, false)?;
    }
    Ok(DecodedTransfer {
        network,
        tron_owner: None,
        tron_permission_id: 0,
        display: display.to_string(),
    })
}
