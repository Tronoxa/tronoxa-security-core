//! Display only. No JS labels, network access, wallet secrets, or modification of signing bytes.
use crate::VaultError;
use ethabi::ethereum_types::U256;
use serde_json::{json, Value};
use VaultError::Corrupt;

type Result<T> = std::result::Result<T, VaultError>;
const TRON_USDT: &str = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
const BSC_USDT: &str = "0x55d398326f99059ff775485246999027b3197955";

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().filter(|s| !s.is_empty()).ok_or(Corrupt)
}

fn units(raw: &str, scale: usize, symbol: &str) -> Result<String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Corrupt);
    }
    let mut digits = format!("{raw:0>width$}", width = scale + 1);
    digits.insert(digits.len() - scale, '.');
    Ok(format!(
        "{} {symbol}",
        digits.trim_end_matches('0').trim_end_matches('.')
    ))
}

fn asset(raw: &str, contract: &str, network: &str) -> Result<String> {
    match (network, contract) {
        ("mainnet", TRON_USDT) => units(raw, 6, "USDT"),
        ("mainnet", "TSSMHYeV2uE9qYH95DqyoCuNCzEL1NvU3S") => units(raw, 18, "SUN"),
        ("mainnet", "TXDk8mbtRbXeYuMNS83CfKPaYYT8XWv9Hz") => units(raw, 18, "USDD"),
        ("bsc-mainnet", BSC_USDT) => units(raw, 18, "USDT"),
        _ => Ok(format!("{raw} (base units)")),
    }
}

fn presentation_in(m: &Value, ar: bool) -> Result<Value> {
    let l = |en: &'static str, arabic: &'static str| if ar { arabic } else { en };
    let op = &m["operation"];
    let details = &op["details"];
    let network = text(m, "network")?;
    let signer = text(m, "signer")?;
    let bsc = matches!(network, "bsc-mainnet" | "bsc-testnet");
    let mut lines = vec![];
    let mut warnings = vec![];
    // The label and the value are on separate lines. Values are native addresses,
    // fixed identifiers and numbers. Never render arbitrary permission names as labels.
    let mut row = |label: &str, value: &str| {
        if value.is_ascii() {
            lines.push(format!("{label}\n\u{2066}{value}\u{2069}"));
        } else {
            lines.push(format!("{label}\n{value}"));
        }
    };
    let kind = op["type"]
        .as_str()
        .or_else(|| op["kind"].as_str())
        .ok_or(Corrupt)?;
    let title;
    let call = if bsc {
        &op["contractCall"]
    } else {
        &details["call"]
    };
    if !call.is_null() {
        let contract = if bsc {
            text(op, "to")?
        } else {
            text(details, "contract")?
        };
        match text(call, "method")? {
            "transfer" => {
                title = l("Send tokens", "إرسال عملات");
                row(
                    l("Amount", "المبلغ"),
                    &asset(text(call, "amountBaseUnits")?, contract, network)?,
                );
                row(l("Recipient", "المستلم"), text(call, "recipient")?);
            }
            "approve" => {
                title = l("Token spending permission", "إذن صرف العملات");
                let limit = text(call, "allowanceBaseUnits")?;
                let allowance = U256::from_dec_str(limit).map_err(|_| Corrupt)?;
                if allowance.is_zero() {
                    warnings.push(l(
                        "This sets the spending allowance to zero.",
                        "سيتم تصفير حد الصرف لهذا العنوان.",
                    ));
                } else if allowance == U256::MAX {
                    warnings.push(l("Unlimited approval. This address can spend your tokens without another confirmation.", "إذن غير محدود. يمكن لهذا العنوان صرف عملاتك دون تأكيد آخر."));
                } else {
                    warnings.push(l(
                        "This address can spend up to this limit without another confirmation.",
                        "يمكن لهذا العنوان صرف عملاتك حتى هذا الحد دون تأكيد آخر.",
                    ));
                }
                row(
                    l("Spender", "العنوان المخوّل بالصرف"),
                    text(call, "spender")?,
                );
                row(
                    l("Allowance", "حد الصرف"),
                    &asset(limit, contract, network)?,
                );
            }
            "swapExactInput" => {
                title = l("Swap tokens", "مبادلة عملات");
                let swap = &call["swap"];
                let path = call["tokenPath"].as_array().ok_or(Corrupt)?;
                let first = path.first().and_then(Value::as_str).ok_or(Corrupt)?;
                let last = path.last().and_then(Value::as_str).ok_or(Corrupt)?;
                row(
                    l("Spend", "المبلغ المدفوع"),
                    &asset(text(swap, "amountIn")?, first, network)?,
                );
                row(
                    l("Minimum received", "أقل مبلغ للاستلام"),
                    &asset(text(swap, "minimumOut")?, last, network)?,
                );
                let recipient = text(swap, "recipient")?;
                row(l("Recipient", "المستلم"), recipient);
                if recipient != text(op, "owner")? {
                    warnings.push(l(
                        "The swap sends funds to a different address.",
                        "سيصل ناتج المبادلة إلى عنوان مختلف.",
                    ));
                }
                row(
                    l("Route", "مسار المبادلة"),
                    &path
                        .iter()
                        .map(|v| v.as_str().ok_or(Corrupt))
                        .collect::<Result<Vec<_>>>()?
                        .join("\n"),
                );
                row(
                    l("Deadline (Unix)", "انتهاء المهلة (Unix)"),
                    text(swap, "deadline")?,
                );
            }
            _ => return Err(Corrupt),
        }
        row(l("Contract", "العقد"), contract);
        let value = if bsc {
            text(op, "valueWei")?
        } else {
            text(details, "callValueSun")?
        };
        if value != "0" {
            warnings.push(l(
                "Additional native currency will also be sent.",
                "سيتم إرسال مبلغ إضافي بعملة الشبكة.",
            ));
            row(
                l("Additional amount", "المبلغ الإضافي"),
                &if bsc {
                    units(value, 18, "BNB")?
                } else {
                    units(value, 6, "TRX")?
                },
            );
        }
    } else {
        match kind {
            "TransferContract" => {
                title = l("Send TRX", "إرسال TRX");
                row(
                    l("Amount", "المبلغ"),
                    &units(text(details, "amountSun")?, 6, "TRX")?,
                );
                row(l("Recipient", "المستلم"), text(details, "recipient")?);
            }
            "EIP-155" | "EIP-2930" | "EIP-1559" if bsc => {
                title = l("Send BNB", "إرسال BNB");
                row(
                    l("Amount", "المبلغ"),
                    &units(text(op, "valueWei")?, 18, "BNB")?,
                );
                row(l("Recipient", "المستلم"), text(op, "to")?);
            }
            "freeEnergySponsorship" => {
                title = l("Request free energy", "طلب طاقة مجانية");
                row(
                    l(
                        "USDT transfer covered by this request",
                        "تحويل USDT المشمول بالطلب",
                    ),
                    text(op, "amount")?,
                );
                row(l("Recipient", "المستلم"), text(op, "recipient")?);
                row(l("Request", "الطلب"), text(op, "requestId")?);
                row(
                    l("Expires (Unix ms)", "انتهاء الطلب بالمللي ثانية (Unix)"),
                    &op["expiresAt"].to_string(),
                );
            }
            "AccountPermissionUpdateContract" => {
                title = l("Change account permissions", "تغيير صلاحيات الحساب");
                warnings.push(l("These keys can control the account. Check every address and threshold. You could lose access.", "هذه المفاتيح تتحكم بالحساب. راجع كل عنوان ووزن وحد مطلوب فقد تفقد الوصول للحساب."));
                let mut permission = |label: &str, p: &Value| -> Result<()> {
                    row(
                        label,
                        &format!(
                            "ID {} · {} {}",
                            p["id"],
                            l("threshold", "الحد المطلوب"),
                            text(p, "threshold")?
                        ),
                    );
                    for key in p["keys"].as_array().ok_or(Corrupt)? {
                        row(
                            &format!("{} {}", l("Weight", "الوزن"), text(key, "weight")?),
                            text(key, "address")?,
                        );
                    }
                    if let Some(bits) = p["operationsBitmap"].as_str().filter(|s| !s.is_empty()) {
                        row(
                            l("Allowed operations (hex)", "العمليات المسموحة (hex)"),
                            bits,
                        );
                    }
                    Ok(())
                };
                permission(l("Owner", "المالك"), &details["ownerPermission"])?;
                if !details["witnessPermission"].is_null() {
                    permission(l("Witness", "الشاهد"), &details["witnessPermission"])?;
                }
                for p in details["activePermissions"].as_array().ok_or(Corrupt)? {
                    permission(l("Active permission", "صلاحية نشطة"), p)?;
                }
            }
            "FreezeBalanceV2Contract"
            | "UnfreezeBalanceV2Contract"
            | "DelegateResourceContract"
            | "UnDelegateResourceContract" => {
                title = match kind {
                    "FreezeBalanceV2Contract" => l("Stake TRX", "تجميد TRX"),
                    "UnfreezeBalanceV2Contract" => l("Unstake TRX", "فك تجميد TRX"),
                    "DelegateResourceContract" => l("Delegate resources", "تفويض الموارد"),
                    _ => l("Reclaim resources", "استرداد الموارد"),
                };
                row(
                    l("Amount", "المبلغ"),
                    &units(text(details, "amountSun")?, 6, "TRX")?,
                );
                row(l("Resource", "المورد"), text(details, "resource")?);
                if let Some(receiver) = details["receiver"].as_str() {
                    row(l("Recipient", "المستلم"), receiver);
                }
                if details["locked"] == true {
                    warnings.push(l(
                        "This delegation locks your resources.",
                        "سيتم قفل الموارد أثناء التفويض.",
                    ));
                    row(
                        l("Lock period (blocks)", "مدة القفل بالكتل"),
                        text(details, "lockPeriod")?,
                    );
                }
            }
            "VoteWitnessContract" => {
                title = l("Vote", "تصويت");
                for vote in details["votes"].as_array().ok_or(Corrupt)? {
                    row(
                        &format!("{} {}", l("Votes", "الأصوات"), text(vote, "votes")?),
                        text(vote, "witness")?,
                    );
                }
            }
            "WithdrawBalanceContract" => title = l("Claim rewards", "سحب المكافآت"),
            "WithdrawExpireUnfreezeContract" => {
                title = l("Withdraw unstaked TRX", "سحب TRX بعد فك التجميد")
            }
            "CancelAllUnfreezeV2Contract" => {
                title = l(
                    "Cancel all unstaking requests",
                    "إلغاء جميع طلبات فك التجميد",
                )
            }
            _ => return Err(Corrupt),
        }
    }
    let chain = if bsc {
        network.to_owned()
    } else {
        format!("TRON · {network}")
    };
    row(l("Network", "الشبكة"), &chain);
    if let Some(owner) = op["owner"].as_str().filter(|s| *s != signer) {
        warnings.push(l(
            "You are signing for another account.",
            "أنت توقّع بالنيابة عن حساب آخر.",
        ));
        row(l("Account", "الحساب"), owner);
    }
    row(l("Signing address", "عنوان التوقيع"), signer);
    if bsc {
        let gas = U256::from_dec_str(text(op, "gasLimit")?).map_err(|_| Corrupt)?;
        let price = text(op, "gasPriceWei").or_else(|_| text(op, "maxFeePerGasWei"))?;
        let cap = gas.full_mul(U256::from_dec_str(price).map_err(|_| Corrupt)?);
        row(
            l("Maximum network fee", "الحد الأقصى لرسوم الشبكة"),
            &units(&cap.to_string(), 18, "BNB")?,
        );
    } else if kind != "freeEnergySponsorship" {
        let limit = text(op, "feeLimitSun")?;
        if limit != "0" {
            row(
                l("Contract fee limit", "حد رسوم العقد"),
                &units(limit, 6, "TRX")?,
            );
        }
        if limit == "0" {
            row(
                l("Network fee", "رسوم الشبكة"),
                l(
                    "No fee cap in the transaction. Network fees may apply.",
                    "لا تتضمن المعاملة حدًا أقصى للرسوم. قد تُخصم رسوم الشبكة.",
                ),
            );
        }
        if op["permissionId"] != 0 {
            row(
                l("Permission ID", "رقم الصلاحية"),
                &op["permissionId"].to_string(),
            );
        }
    }
    Ok(json!({"title": title, "body": lines.join("\n\n"), "warning": warnings.join("\n")}))
}

// A single approval can only cover a plain transfer and one unambiguous
// payment. Everything else keeps the dedicated review and its warnings.
fn compact(m: &Value) -> Option<Value> {
    let op = &m["operation"];
    let signer = m["signer"].as_str()?;
    let d = &op["details"];
    let net = m["network"].as_str()?;
    let mut field = json!({"sender":signer});
    if net == "mainnet" && op["owner"] == signer && op["kind"] == "freeEnergySponsorship" {
        field["asset"] = json!("sponsor");
        field["recipient"] = op["recipient"].clone();
        field["amount"] = op["amount"].clone();
        field["expires"] = op["expiresAt"].clone();
        field["fee"] = json!("0 TRX");
        return Some(field);
    }
    let (to, raw, name, scale, fee) = match net {
        "mainnet"
            if op["owner"] == signer && op["permissionId"] == 0 && op["memoHex"].is_null() =>
        {
            let limit = op["feeLimitSun"].as_str()?.parse::<u64>().ok()?;
            field["expires"] = json!(op["expirationMs"].as_str()?.parse::<u64>().ok()?);
            match op["type"].as_str()? {
                "TransferContract" if limit == 0 => (
                    d["recipient"].as_str()?,
                    d["amountSun"].as_str()?,
                    "TRX",
                    6,
                    String::new(),
                ),
                "TriggerSmartContract"
                    if d["callValueSun"] == "0"
                        && d["contract"] == TRON_USDT
                        && d["call"]["method"] == "transfer"
                        && (1..=50_000_000).contains(&limit) =>
                {
                    field["contract"] = json!(TRON_USDT);
                    (
                        d["call"]["recipient"].as_str()?,
                        d["call"]["amountBaseUnits"].as_str()?,
                        "TRC20",
                        6,
                        units(&limit.to_string(), 6, "TRX").ok()?,
                    )
                }
                _ => return None,
            }
        }
        "bsc-mainnet"
            if op["valueWei"] == "0"
                && op["to"] == BSC_USDT
                && op["type"] == "EIP-155"
                && op["chainId"] == 56
                && op["contractCall"]["method"] == "transfer" =>
        {
            let gas = U256::from_dec_str(op["gasLimit"].as_str()?).ok()?;
            let price = U256::from_dec_str(op["gasPriceWei"].as_str()?).ok()?;
            field["contract"] = json!(BSC_USDT);
            field["expires"] = json!(0);
            (
                op["contractCall"]["recipient"].as_str()?,
                op["contractCall"]["amountBaseUnits"].as_str()?,
                "BEP20",
                18,
                units(&gas.full_mul(price).to_string(), 18, "BNB").ok()?,
            )
        }
        _ => return None,
    };
    if raw == "0" || raw.len() > 78 {
        return None;
    }
    field["recipient"] = json!(to);
    field["amount"] = json!(units(raw, scale, "").ok()?.trim_end());
    field["asset"] = json!(name);
    field["fee"] = json!(fee);
    Some(field)
}

pub(crate) fn presentation(m: &Value) -> Result<Value> {
    Ok(json!({"en":presentation_in(m,false)?, "ar":presentation_in(m,true)?, "compact":compact(m)}))
}
