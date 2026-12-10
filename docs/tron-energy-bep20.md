# TRONOXA: TRON Energy, USDT TRC-20 and payment with USDT BEP-20

[العربية](tron-energy-bep20.ar.md) · [Security Core](../README.md) · [Official website](https://tronoxa.com/)

TRONOXA supports an Energy service payment in USDT BEP-20 on BNB Smart Chain (BSC) for supported USDT transfers on TRON. The payment buys a resource service for the sending TRON address. It does not move the recipient's USDT from BSC to TRON.

This guide is published by the TRONOXA team. It explains the product workflow and its security boundaries; the Energy service's pricing and order orchestration are outside this repository's [published source scope](../PUBLISHED_SCOPE.md).

**Try it first:** the [interactive wallet walkthrough](https://tronoxa.com/learn/?utm_source=github&utm_medium=documentation&utm_campaign=energy_guide_20261210) uses **real, current TRONOXA Energy service quotes** while simulating wallet transactions. You do not need to connect a wallet or enter a recovery phrase to try the walkthrough. A successful simulated step is not a payment or an on-chain transfer.

## One workflow, three separate outcomes

| Stage | What happens | What success establishes |
| --- | --- | --- |
| BSC service payment | The user authorizes a USDT BEP-20 payment for the selected Energy service. BNB is needed for BSC gas. | The service payment transaction was confirmed. |
| TRON Energy delivery | The service arranges Energy delegation to the sending TRON address. | The requested resources have arrived; confirm delivery before proceeding. |
| TRON USDT transfer | The user reviews the recipient and amount, then signs the USDT TRC-20 transfer locally. | The separate transfer transaction was confirmed on TRON. |

A confirmed BSC payment alone does not prove that Energy has arrived or that the recipient has received USDT. Keep the service order, BSC payment hash and final TRON transfer hash distinct. After an interrupted session, check the existing order and transaction statuses before initiating another payment.

## What the Energy price includes

The service quote covers the selected Energy service. It is not a guaranteed total transaction cost.

| Cost or resource | Where it belongs |
| --- | --- |
| Energy service price | The selected quote, paid using an available payment method such as TRX or USDT BEP-20. |
| BSC payment gas | Paid in BNB when making the BEP-20 service payment. |
| TRON Bandwidth | A separate resource used by the final TRON transaction; insufficient resources can result in a TRX charge. |
| Uncovered Energy and applicable activation costs | Depend on the transaction and account state; check the application's current estimate. |

Energy requirements vary. A displayed package is not a guarantee that every transaction uses that amount. Compare the **complete current estimate**, including network costs, before authorizing a payment.

## Inspect a real quote without connecting a wallet

The walkthrough reads this public website endpoint:

```sh
curl --fail --silent --show-error --max-time 10 \
  -H 'Cache-Control: no-cache' \
  https://tronoxa.com/api/v1/quotes/energy-price
```

This is a read-only GET request. It does not create an order, request a signature or transfer funds. The endpoint is a website quote feed, not a payment API or a version-stable public SDK contract.

The response's `packages` array contains fields including:

| Field | Meaning |
| --- | --- |
| `requestedEnergy` / `energyAmount` | Requested and quoted Energy units. |
| `durationHours` | Quoted rental duration. |
| `rentalCostTrx` | Service price for the TRX payment option. |
| `bscUsdtAmount` | Service price for the USDT BEP-20 payment option. |
| `quotedAt` / `expiresAt` | Quote creation and expiry timestamps. |
| `networkFeesIncluded` | Whether network fees are included; the current feed reports `false`. |

Check `expiresAt` before displaying a quote as current, and remove or refresh it when it expires. Also refresh when returning to a backgrounded page. Do not keep displaying the last successful value as a live offer after a failed refresh.

A display quote does not authorize payment. A real order must validate its own current quote and transaction details before the user signs. Prices can change; this guide intentionally does not promise a fixed dollar price or savings percentage.

## Where the keys and signatures stay

The wallet signs transactions on the user's device. Energy delegation to a public TRON address does not give the provider the wallet's signing authority. The BSC service payment and TRON transfer are separate authorizations with separate transaction results.

Review the published [TRON security architecture](../README.md#security-architecture), [BSC provenance](../provenance/BSC_PROVENANCE.md) and [BSC threat model](../packages/bsc-core/THREAT_MODEL.md). Source publication helps inspection; it is not proof that every wallet build is identical to the source or free from vulnerabilities.

Never enter a recovery phrase or private key into the walkthrough, a support message, or a GitHub issue.

## Common questions

**Can I send USDT TRC-20 if I have no TRX?**  
That depends on available resources and account state. Paying for Energy with USDT BEP-20 can cover the Energy service payment, but it does not automatically cover TRON Bandwidth, activation or other applicable costs. BNB is still needed for the BSC payment. Check the full estimate in the app.

**Does USDT BEP-20 become USDT TRC-20 through this feature?**  
No. The BEP-20 transaction pays for an Energy service. The final transfer uses the USDT already on the sending TRON account. This flow is not a token bridge or a swap.

**Are the walkthrough prices invented?**  
No. They are real TRONOXA Energy service quotes with an expiry. The walkthrough's transactions are simulated, and the service quote excludes additional network costs.

**Does buying Energy complete my USDT transfer?**  
No. Confirm Energy delivery, then review and authorize the separate TRON transfer. Only its confirmed transaction establishes the final transfer result.

## Official references

- [Interactive walkthrough](https://tronoxa.com/learn/)
- [USDT TRC-20 fee guide and calculator](https://tronoxa.com/usdt-trc20-transfer-fees)
- [Verified TRONOXA links](https://tronoxa.com/official-links)
- [Service terms](https://tronoxa.com/terms)
- [TRON resource model](https://developers.tron.network/docs/resource-model)

Last reviewed: 10 December 2026. Product behavior and quote formats can change.
