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
