use super::*;
use TransferNetwork::{BscMainnet, BscTestnet, TronMainnet};

fn fixture(label: &str) -> Vec<u8> {
    // Bytes serialized independently by TronWeb and ethers using public synthetic accounts.
    let cases: Value =
        serde_json::from_str(include_str!("../tests/fixtures/network-transactions.json")).unwrap();
    hex::decode(cases[label].as_str().unwrap()).unwrap()
}

fn display(network: TransferNetwork, label: &str) -> Value {
    let decoded = decode_transaction(network, &fixture(label)).unwrap();
    serde_json::from_str(&decoded.display).unwrap()
}

#[test]
fn tronweb_transfers_staking_swap_and_permission_decode_from_wire() {
    let trx = display(TronMainnet, "trx");
    let receiver = &trx["details"]["recipient"];
    assert_eq!(trx["details"]["amountSun"], "3500000");
    assert_ne!(receiver, &trx["owner"]);
    let token = display(TronMainnet, "trc20");
    assert_eq!(token["details"]["call"]["recipient"], *receiver);
    assert_eq!(token["details"]["call"]["amountBaseUnits"], "1234567");
    let stake = display(TronMainnet, "stake");
    assert_eq!(stake["details"]["resource"], "Energy");
    assert_eq!(stake["details"]["amountSun"], "2000000");
    let swap = display(TronMainnet, "swap");
    assert_eq!(swap["details"]["call"]["pools"], json!(["V2"]));
    assert_eq!(swap["details"]["call"]["poolFees"], json!(["500"]));
    assert_eq!(swap["details"]["call"]["swap"]["recipient"], *receiver);
    assert_eq!(swap["details"]["call"]["swap"]["minimumOut"], "333");
    let permission = display(TronMainnet, "permission");
    assert_eq!(permission["type"], "AccountPermissionUpdateContract");
    assert_eq!(
        permission["details"]["activePermissions"][0]["keys"][0]["weight"],
        "1"
    );
}

#[test]
fn ethers_transactions_bind_chain_gas_recipient_and_amount() {
    let legacy = display(BscMainnet, "bsc0");
    assert_eq!(legacy["valueWei"], "9");
    assert_eq!(legacy["type"], "EIP-155");
    for label in ["bsc1", "bsc2"] {
        let tx = display(BscMainnet, label);
        assert_eq!(tx["chainId"], 56);
        assert_eq!(tx["nonce"], "3");
        assert_eq!(tx["gasLimit"], "55000");
        assert_eq!(
            tx["accessList"][0]["storageKeys"][0],
            format!("0x{}", "02".repeat(32))
        );
        assert_eq!(
            tx["contractCall"]["recipient"],
            format!("0x{}", "33".repeat(20))
        );
        assert_eq!(tx["contractCall"]["amountBaseUnits"], "1234567");
        assert!(decode_transaction(BscTestnet, &fixture(label)).is_err());
    }
}

#[test]
fn trailing_fields_and_invalid_abi_lengths_are_rejected() {
    for (network, label) in [(TronMainnet, "trx"), (BscMainnet, "bsc1")] {
        let mut raw = fixture(label);
        raw.extend_from_slice(&[0x78, 0x01]);
        assert!(decode_transaction(network, &raw).is_err());
    }
    let raw: proto::RawTransaction = protobuf(&fixture("swap")).unwrap();
    let call: proto::Trigger =
        protobuf(&raw.contracts[0].parameter.as_ref().unwrap().value).unwrap();
    let mut malformed = call.data;
    // Replace token path length with a value larger than the available body.
    malformed[4 + 8 * 32..4 + 9 * 32].fill(0xff);
    assert!(contract_call(&malformed, true).is_err());
}

#[test]
fn presentation_comes_from_decoded_wire_and_ignores_fake_reason() {
    use crate::review_presentation::presentation;
    for (network, label) in [
        (TronMainnet, "trx"),
        (TronMainnet, "trc20"),
        (TronMainnet, "stake"),
        (TronMainnet, "permission"),
        (TronMainnet, "swap"),
        (BscMainnet, "bsc0"),
        (BscMainnet, "bsc1"),
        (BscMainnet, "bsc2"),
    ] {
        let op = display(network, label);
        let mut model = json!({"operation":op,"signer":"fixture","network":network.label()});
        let view = presentation(&model).unwrap();
        model["reason"] = json!("Fake reason: send only 1 TRX");
        assert_eq!(view, presentation(&model).unwrap());
        let english = view["en"]["body"].as_str().unwrap();
        let arabic = view["ar"]["body"].as_str().unwrap();
        assert!(!view.to_string().contains("Fake reason"));
        if label == "trx" {
            for body in [english, arabic] {
                assert!(body.contains("3.5 TRX"));
                assert!(body.contains(op["details"]["recipient"].as_str().unwrap()));
            }
        }
        if label == "permission" {
            assert!(view["ar"]["warning"].as_str().unwrap().contains("تفقد"));
            assert!(english.contains(
                op["details"]["ownerPermission"]["keys"][0]["address"]
                    .as_str()
                    .unwrap()
            ));
            assert!(english.contains(
                op["details"]["activePermissions"][0]["keys"][0]["address"]
                    .as_str()
                    .unwrap()
            ));
        }
        if label == "bsc2" {
            assert!(english.contains("Maximum network fee"));
            assert!(english.contains(op["contractCall"]["recipient"].as_str().unwrap()));
        }
    }
}

#[test]
fn native_display_distinguishes_known_contracts_and_allowances_exactly() {
    use crate::review_presentation::presentation;
    let mut op = display(BscMainnet, "bsc1");
    op["to"] = json!("0x55d398326f99059ff775485246999027b3197955");
    op["contractCall"]["amountBaseUnits"] = json!("1000000000000000001");
    let mut model = json!({"operation":op,"signer":"fixture","network":"bsc-mainnet"});
    let body = |m: &Value| {
        presentation(m).unwrap()["en"]["body"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert!(body(&model).contains("1.000000000000000001 USDT"));
    model["network"] = json!("bsc-testnet");
    assert!(body(&model).contains("1000000000000000001 (base units)"));
    assert!(!body(&model).contains("USDT"));
    model["network"] = json!("bsc-mainnet");
    model["operation"]["contractCall"] = json!({"method":"approve","spender":"fixture-spender","allowanceBaseUnits":U256::MAX.to_string()});
    let approval = presentation(&model).unwrap();
    assert!(approval["ar"]["warning"]
        .as_str()
        .unwrap()
        .contains("غير محدود"));
    assert!(approval["en"]["warning"]
        .as_str()
        .unwrap()
        .contains("Unlimited"));
    assert!(body(&model).contains("fixture-spender"));
    model["operation"]["contractCall"]["allowanceBaseUnits"] = json!("0");
    assert!(presentation(&model).unwrap()["en"]["warning"]
        .as_str()
        .unwrap()
        .contains("zero"));
    model["operation"]["contractCall"]["allowanceBaseUnits"] = json!("1");
    assert!(body(&model).contains("0.000000000000000001 USDT"));
    let mut tron = display(TronMainnet, "trc20");
    tron["details"]["contract"] = json!("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t");
    let owner = tron["owner"].clone();
    let model = json!({"operation":tron,"signer":owner,"network":"mainnet"});
    assert!(body(&model).contains("1.234567 USDT"));
}

#[test]
fn combined_review_is_only_for_plain_mainnet_transfers() {
    use crate::review_presentation::presentation;
    let mut op = display(TronMainnet, "trc20");
    op["details"]["contract"] = json!("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t");
    op["feeLimitSun"] = json!("50000000");
    let mut m = json!({"network":"mainnet","signer":op["owner"],"operation":op});
    let compact = |m: &Value| presentation(m).unwrap()["compact"].clone();
    assert_eq!(compact(&m)["amount"], "1.234567");
    assert_eq!(compact(&m)["fee"], "50 TRX");
    for (k, v) in [
        ("feeLimitSun", json!("50000001")),
        ("memoHex", json!("00")),
        ("permissionId", json!(2)),
    ] {
        let mut altered = m.clone();
        altered["operation"][k] = v;
        assert!(compact(&altered).is_null());
    }
    m["operation"]["details"]["callValueSun"] = json!("1");
    assert!(compact(&m).is_null());
    m["operation"] = display(TronMainnet, "permission");
    assert!(compact(&m).is_null());
}
