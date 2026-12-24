import Foundation

struct TransactionSummary: Equatable {
    let title: String
    let warning: String
    let body: String
    struct Compact: Decodable, Equatable {
        let asset, sender, amount, recipient, fee: String
        let contract: String?
        let expires: Int64
        var permission: Int? = nil
    }
    var compact: Compact?
    var direct: Compact?

    // This projection cannot participate in the energy-plan protocol.
    private static func directFields(_ root: [String:Any], _ compact: Compact?) -> Compact? {
        if compact?.asset == "BEP20" { return compact }
        guard let op = root["operation"] as? [String:Any], let sender = root["signer"] as? String,
              let type = op["type"] as? String else { return nil }
        func units(_ raw: Any?, _ scale: Int) -> String? {
            guard let value = raw as? String, (1...78).contains(value.count),
                  value.utf8.allSatisfy({ (48...57).contains($0) }) else { return nil }
            if scale == 0 { return value }
            let digits = String(repeating: "0", count: max(0, scale + 1 - value.count)) + value
            var fraction = String(digits.suffix(scale))
            while fraction.last == "0" { fraction.removeLast() }
            return String(digits.dropLast(scale)) + (fraction.isEmpty ? "" : "." + fraction)
        }
        if root["network"] as? String == "bsc-mainnet", type == "EIP-155", op["chainId"] as? Int == 56,
           op["contractCall"] == nil || op["contractCall"] is NSNull,
           let recipient = op["to"] as? String, let value = units(op["valueWei"],18),
           let gas = units(op["gasLimit"],0), let price = units(op["gasPriceWei"],0),
           gas.count <= 19, price.count <= 19,
           var g = Decimal(string: gas), var p = Decimal(string: price) {
            var total = Decimal()
            guard NSDecimalMultiply(&total, &g, &p, .plain) == .noError,
                  let fee = units(NSDecimalNumber(decimal: total).stringValue,18) else { return nil }
            return Compact(asset:"BNB", sender:sender, amount:value, recipient:recipient,
                           fee:fee + " BNB", contract:nil, expires:0)
        }
        guard root["network"] as? String == "mainnet", op["owner"] as? String == sender,
              op["memoHex"] == nil || op["memoHex"] is NSNull,
              let details = op["details"] as? [String:Any], let permission = op["permissionId"] as? Int,
              let time = op["expirationMs"] as? String, let expires = Int64(time),
              let limit = units(op["feeLimitSun"],6) else { return nil }
        if type == "TransferContract", limit == "0", let recipient = details["recipient"] as? String,
           let value = units(details["amountSun"],6) {
            return Compact(asset:"TRX", sender:sender, amount:value, recipient:recipient, fee:"",
                           contract:nil, expires:expires, permission:permission)
        }
        guard type == "TriggerSmartContract", details["callValueSun"] as? String == "0",
              let call = details["call"] as? [String:Any], call["method"] as? String == "transfer",
              let recipient = call["recipient"] as? String, let contract = details["contract"] as? String,
              contract != "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" else { return nil }
        let symbol = ["TSSMHYeV2uE9qYH95DqyoCuNCzEL1NvU3S":"SUN",
                      "TXDk8mbtRbXeYuMNS83CfKPaYYT8XWv9Hz":"USDD"][contract] ?? "RAW"
        guard let value = units(call["amountBaseUnits"], symbol == "RAW" ? 0 : 18) else { return nil }
        return Compact(asset:symbol, sender:sender, amount:value, recipient:recipient,
                       fee:limit == "0" ? "" : limit + " TRX", contract:contract, expires:expires, permission:permission)
    }
    var payment: String?
    var paymentFields: Compact?
    var rates: [String:Double]?

    // JS never supplies a title, warning, destination or amount for the native view.
    static func parse(_ data: Data, id: String, language: String) throws -> TransactionSummary {
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              root["walletId"] as? String == id, root["operation"] is [String: Any],
              let views = root["presentation"] as? [String: Any],
              let fields = views[language == "ar" ? "ar" : "en"] as? [String: String],
              let title = fields["title"], !title.isEmpty,
              let warning = fields["warning"],
              let body = fields["body"], !body.isEmpty
        else { throw CocoaError(.fileReadCorruptFile) }
        var result = TransactionSummary(title: title, warning: warning, body: body)
        if let compact = views["compact"] as? [String: Any] {
            result.compact = try JSONDecoder().decode(Compact.self, from: JSONSerialization.data(withJSONObject: compact))
        }
        result.direct = directFields(root, result.compact)
        return result
    }
}

func reviewWords(_ language: String) -> [String] {
    switch language {
    case "ar": return ["مراجعة تحويل USDT", "من", "إلى", "رسوم الشبكة", "استهلاك الطاقة", "الباندويث", "عادي", "حرق TRX", "طاقة", "الدفع بـ TRX", "الدفع بـ USDT", "التوفير", "برعاية Tronoxa", "لديك {n} عمليات مجانية", "لا يشمل الباندويث", "لم يتم العثور على مؤشرات خطورة لهذا العنوان.", "راجع عنوان المستلم بعناية.", "هذا العنوان محظور.", "جارٍ فحص العنوان…", "خدمة الطاقة غير متاحة حاليًا", "دفع الطاقة"]
    case "fa": return ["بررسی انتقال USDT", "از", "به", "کارمزد شبکه", "مصرف انرژی", "پهنای باند", "عادی", "سوزاندن TRX", "انرژی", "پرداخت با TRX", "پرداخت با USDT", "صرفه‌جویی", "با حمایت Tronoxa", "تعداد اجاره‌های رایگان باقی‌مانده: {n}", "پهنای باند شامل نمی‌شود", "برای این آدرس نشانه خطری یافت نشد.", "آدرس گیرنده را با دقت بررسی کنید.", "این آدرس مسدود است.", "در حال بررسی آدرس…", "سرویس انرژی در حال حاضر در دسترس نیست", "پرداخت انرژی"]
    case "tr": return ["USDT transferini incele", "Gönderen", "Alıcı", "Ağ ücreti", "Enerji tüketimi", "Bant genişliği", "Normal", "TRX yak", "Enerji", "TRX ile öde", "USDT ile öde", "Tasarruf", "Tronoxa sponsorlu", "{n} ücretsiz kiralamanız var", "Bant genişliği hariç", "Bu adreste risk göstergesi bulunamadı.", "Alıcı adresini dikkatle kontrol edin.", "Bu adres engellendi.", "Adres kontrol ediliyor…", "Enerji hizmeti şu anda kullanılamıyor", "Enerji ödemesi"]
    case "zh-Hans": return ["核对 USDT 转账", "转出方", "接收方", "网络费用", "能量消耗", "带宽", "普通", "燃烧 TRX", "能量", "使用 TRX 支付", "使用 USDT 支付", "节省", "Tronoxa 赞助", "您有 {n} 次免费租赁", "不含带宽", "未发现此地址存在风险迹象。", "请仔细核对收款地址。", "该地址已被拦截。", "正在检查地址…", "能量服务暂不可用", "能量付款"]
    case "ru": return ["Проверка перевода USDT", "Откуда", "Куда", "Комиссия сети", "Расход энергии", "Пропускная способность", "Обычный", "Сжечь TRX", "Энергия", "Оплатить в TRX", "Оплатить в USDT", "Экономия", "За счёт Tronoxa", "Осталось бесплатных аренд: {n}", "Пропускная способность не включена", "Для этого адреса признаки риска не обнаружены.", "Внимательно проверьте адрес получателя.", "Адрес заблокирован.", "Проверка адреса…", "Сервис энергии сейчас недоступен", "Оплата энергии"]
    case "pt-BR": return ["Revisar envio de USDT", "De", "Para", "Taxa de rede", "Consumo de energia", "Largura de banda", "Padrão", "Queimar TRX", "Energia", "Pagar em TRX", "Pagar em USDT", "Economia", "Por conta da Tronoxa", "Aluguéis gratuitos restantes: {n}", "Largura de banda não incluída", "Nenhum indício de risco neste endereço.", "Confira o endereço do destinatário.", "Este endereço foi bloqueado.", "Verificando endereço…", "Serviço de energia indisponível no momento", "Pagamento de energia"]
    default: return ["Review USDT transfer", "From", "To", "Network fee", "Energy consumption", "Bandwidth", "Normal", "Burn TRX", "Energy", "Pay TRX", "Pay USDT", "Save", "Sponsored by Tronoxa", "You have {n} free rentals", "Bandwidth not included", "No risk indicators were found for this address.", "Check the recipient carefully.", "This address is blocked.", "Checking address…", "Energy service is currently unavailable", "Energy payment"]
    }
}
