package com.tronoxa.walletvault

import org.json.JSONObject

/** Only native decoded transfers supply the signed fields. Rates are separate numeric estimates. */
internal class TransactionSummary private constructor(
    val title: String, val body: String, val warning: String, val language: String,
    val compact: JSONObject? = null, val payment: String? = null,
    val paymentFields: JSONObject? = null, val rates: JSONObject? = null, val direct: JSONObject? = null
) {
    fun combined(fee: TransactionSummary?, method: String, rates: JSONObject?) =
        TransactionSummary(reviewWords(language)[0],body,warning,language,compact,method,fee?.compact,rates)

    companion object {
        // A preview has no handle and can never supply an approval callback.
        fun preview(language: String, mode: String, rates: JSONObject, last: JSONObject?) =
            TransactionSummary(reviewWords(language)[0], "", "", language,
                last ?: JSONObject().put("asset","TRC20").put("amount","—").put("sender","—").put("recipient","—"),
                mode, null, rates)

        // Derived only from the native review JSON. Never feed these additional
        // formats into an energy plan, or infer precision from a contact or JS.
        private fun directFields(root: JSONObject, compact: JSONObject?): JSONObject? {
            if (compact?.optString("asset") == "BEP20") return compact
            val op = root.getJSONObject("operation")
            val sender = root.getString("signer")
            val result = JSONObject().put("sender",sender).put("expires",0)
            fun units(raw: String, scale: Int): String {
                require(raw.matches(Regex("[0-9]{1,78}")))
                return raw.toBigInteger().toBigDecimal(scale).stripTrailingZeros().toPlainString()
            }
            if (root.optString("network") == "bsc-mainnet" && op.optString("type") == "EIP-155" &&
                op.optInt("chainId") == 56 && op.isNull("contractCall")) {
                val cap = op.getString("gasLimit").toBigInteger() * op.getString("gasPriceWei").toBigInteger()
                return result.put("asset","BNB").put("amount",units(op.getString("valueWei"),18))
                    .put("recipient",op.getString("to")).put("fee",units(cap.toString(),18)+" BNB")
            }
            if (root.optString("network") != "mainnet" || op.optString("owner") != sender || !op.isNull("memoHex")) return null
            val details = op.getJSONObject("details")
            result.put("expires",op.getLong("expirationMs")).put("permission",op.getInt("permissionId"))
            val limit = op.getString("feeLimitSun")
            result.put("fee", if (limit == "0") "" else units(limit,6)+" TRX")
            if (op.optString("type") == "TransferContract" && limit == "0") {
                return result.put("asset","TRX").put("recipient",details.getString("recipient"))
                    .put("amount",units(details.getString("amountSun"),6))
            }
            if (op.optString("type") != "TriggerSmartContract" || details.optString("callValueSun") != "0") return null
            val call = details.getJSONObject("call")
            if (call.optString("method") != "transfer") return null
            val contract = details.getString("contract")
            val symbol = when (contract) {
                "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t" -> return null
                "TSSMHYeV2uE9qYH95DqyoCuNCzEL1NvU3S" -> "SUN"
                "TXDk8mbtRbXeYuMNS83CfKPaYYT8XWv9Hz" -> "USDD"
                else -> "RAW"
            }
            return result.put("asset",symbol).put("contract",contract).put("recipient",call.getString("recipient"))
                .put("amount",units(call.getString("amountBaseUnits"),if(symbol=="RAW") 0 else 18))
        }

        fun parse(display: ByteArray, id: String, language: String): TransactionSummary {
            val root = JSONObject(display.toString(Charsets.UTF_8))
            require(root.getString("walletId") == id)
            root.getJSONObject("operation")
            val fields = root.getJSONObject("presentation").getJSONObject(if (language == "ar") "ar" else "en")
            val title = fields.get("title") as String
            val body = fields.get("body") as String
            val warning = fields.get("warning") as String
            require(title.isNotBlank() && body.isNotBlank())
            val compact = root.getJSONObject("presentation").optJSONObject("compact")
            return TransactionSummary(title, body, warning, language, compact,
                direct = runCatching { directFields(root,compact) }.getOrNull())
        }
    }
}

internal fun reviewWords(language: String): List<String> = when (language) {
    "ar" -> listOf("مراجعة تحويل USDT", "من", "إلى", "رسوم الشبكة", "استهلاك الطاقة", "الباندويث", "عادي", "حرق TRX", "طاقة", "الدفع بـ TRX", "الدفع بـ USDT", "التوفير", "برعاية Tronoxa", "لديك {n} عمليات مجانية", "لا يشمل الباندويث", "لم يتم العثور على مؤشرات خطورة لهذا العنوان.", "راجع عنوان المستلم بعناية.", "هذا العنوان محظور.", "جارٍ فحص العنوان…", "خدمة الطاقة غير متاحة حاليًا", "دفع الطاقة")
    "fa" -> listOf("بررسی انتقال USDT", "از", "به", "کارمزد شبکه", "مصرف انرژی", "پهنای باند", "عادی", "سوزاندن TRX", "انرژی", "پرداخت با TRX", "پرداخت با USDT", "صرفه‌جویی", "با حمایت Tronoxa", "تعداد اجاره‌های رایگان باقی‌مانده: {n}", "پهنای باند شامل نمی‌شود", "برای این آدرس نشانه خطری یافت نشد.", "آدرس گیرنده را با دقت بررسی کنید.", "این آدرس مسدود است.", "در حال بررسی آدرس…", "سرویس انرژی در حال حاضر در دسترس نیست", "پرداخت انرژی")
    "tr" -> listOf("USDT transferini incele", "Gönderen", "Alıcı", "Ağ ücreti", "Enerji tüketimi", "Bant genişliği", "Normal", "TRX yak", "Enerji", "TRX ile öde", "USDT ile öde", "Tasarruf", "Tronoxa sponsorlu", "{n} ücretsiz kiralamanız var", "Bant genişliği hariç", "Bu adreste risk göstergesi bulunamadı.", "Alıcı adresini dikkatle kontrol edin.", "Bu adres engellendi.", "Adres kontrol ediliyor…", "Enerji hizmeti şu anda kullanılamıyor", "Enerji ödemesi")
    "zh-Hans" -> listOf("核对 USDT 转账", "转出方", "接收方", "网络费用", "能量消耗", "带宽", "普通", "燃烧 TRX", "能量", "使用 TRX 支付", "使用 USDT 支付", "节省", "Tronoxa 赞助", "您有 {n} 次免费租赁", "不含带宽", "未发现此地址存在风险迹象。", "请仔细核对收款地址。", "该地址已被拦截。", "正在检查地址…", "能量服务暂不可用", "能量付款")
    "ru" -> listOf("Проверка перевода USDT", "Откуда", "Куда", "Комиссия сети", "Расход энергии", "Пропускная способность", "Обычный", "Сжечь TRX", "Энергия", "Оплатить в TRX", "Оплатить в USDT", "Экономия", "За счёт Tronoxa", "Осталось бесплатных аренд: {n}", "Пропускная способность не включена", "Для этого адреса признаки риска не обнаружены.", "Внимательно проверьте адрес получателя.", "Адрес заблокирован.", "Проверка адреса…", "Сервис энергии сейчас недоступен", "Оплата энергии")
    "pt-BR" -> listOf("Revisar envio de USDT", "De", "Para", "Taxa de rede", "Consumo de energia", "Largura de banda", "Padrão", "Queimar TRX", "Energia", "Pagar em TRX", "Pagar em USDT", "Economia", "Por conta da Tronoxa", "Aluguéis gratuitos restantes: {n}", "Largura de banda não incluída", "Nenhum indício de risco neste endereço.", "Confira o endereço do destinatário.", "Este endereço foi bloqueado.", "Verificando endereço…", "Serviço de energia indisponível no momento", "Pagamento de energia")
    else -> listOf("Review USDT transfer", "From", "To", "Network fee", "Energy consumption", "Bandwidth", "Normal", "Burn TRX", "Energy", "Pay TRX", "Pay USDT", "Save", "Sponsored by Tronoxa", "You have {n} free rentals", "Bandwidth not included", "No risk indicators were found for this address.", "Check the recipient carefully.", "This address is blocked.", "Checking address…", "Energy service is currently unavailable", "Energy payment")
}
