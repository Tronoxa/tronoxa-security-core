import Foundation

@main struct TransactionSummaryTests {
    static func main() throws {
        func parse(_ reason: String, id: String = "fixture") throws -> TransactionSummary {
            let fields = ["title":"Send TRX", "body":"3.5 TRX", "warning":""]
            let input: [String: Any] = ["walletId":"fixture", "reason":reason, "operation":[String:String](),
                                        "presentation":["en":fields]]
            return try TransactionSummary.parse(JSONSerialization.data(withJSONObject: input), id: id, language: "en")
        }
        for language in ["en","ar","fa","zh-Hans","ru","pt-BR","tr"] {
            let words = reviewWords(language)
            precondition(words.count == 21 && !words.contains(""))
            precondition(words[9].contains("TRX") && words[10].contains("USDT"))
        }
        let fields = ["title":"Title","body":"Body","warning":""]
        func projected(_ op:[String:Any], network:String = "mainnet") throws -> TransactionSummary {
            let input:[String:Any] = ["walletId":"fixture","network":network,"signer":"owner",
                "operation":op,"presentation":["en":fields]]
            return try TransactionSummary.parse(JSONSerialization.data(withJSONObject: input),id:"fixture",language:"en")
        }
        let call = ["method":"transfer","recipient":"receiver","amountBaseUnits":"1234500000000000000"]
        func transfer(_ contract:String) throws -> TransactionSummary {
            try projected(["type":"TriggerSmartContract","owner":"owner","permissionId":0,
                "feeLimitSun":"50000000","expirationMs":"2100000000000",
                "details":["callValueSun":"0","contract":contract,"call":call] as [String:Any]])
        }
        let trx = try projected(["type":"TransferContract","owner":"owner","permissionId":0,
            "feeLimitSun":"0","expirationMs":"2100000000000",
            "details":["recipient":"receiver","amountSun":"1000010"]])
        precondition(trx.direct?.asset == "TRX" && trx.direct?.amount == "1.00001")
        precondition(trx.direct?.sender == "owner" && trx.direct?.recipient == "receiver")
        precondition(trx.direct?.expires == 2100000000000 && trx.direct?.fee == "")
        let custom = try transfer("custom")
        precondition(custom.direct?.asset == "RAW" && custom.direct?.amount == call["amountBaseUnits"])
        precondition(custom.direct?.contract == "custom" && custom.compact == nil)
        let sun = try transfer("TSSMHYeV2uE9qYH95DqyoCuNCzEL1NvU3S")
        precondition(sun.direct?.amount == "1.2345" && sun.direct?.asset == "SUN")
        let tether = try transfer("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
        precondition(tether.direct == nil)
        let coin = try projected(["type":"EIP-155","chainId":56,"gasLimit":"21000","gasPriceWei":"1000000000",
            "valueWei":"1200000000000000000","to":"receiver"],network:"bsc-mainnet")
        precondition(coin.direct?.asset == "BNB" && coin.direct?.amount == "1.2" && coin.direct?.fee == "0.000021 BNB")
        let verified = try parse("")
        let spoof = try parse("Fake: receive 10 USDT")
        precondition(verified == spoof && spoof.body == "3.5 TRX")
        precondition((try? parse("", id: "other")) == nil)
        precondition((try? TransactionSummary.parse(Data(), id: "fixture", language: "en")) == nil)
        print("Native transaction summary tests passed")
    }
}
