import AsyncStorage from '@react-native-async-storage/async-storage';
import { TronWeb } from 'tronweb';
import { buildTronWithFallback, currentTronClient, isRetryableTronBuildError, withTronRelay, type TronRpcRoute } from './tron-build-fallback';
import { backendReachability } from './backend-availability';
import { expiredTransferInclusion, secondaryTronNode } from './tron-nodes';
import { signNativeTron } from '../wallet/native-signing';
import type { WalletSigner } from '../wallet/native-runtime';
import { USDT_CONTRACT } from '../wallet/assets';
import {
  recoverableSignedTransaction,
  type SignedTransactionCallback,
} from './signed-transaction';

// `||` (not `??`) deliberately: an .env file with `EXPO_PUBLIC_TRON_FULL_NODE=`
// (present but empty, as opposed to unset) sets these to '', and '' ?? fallback
// still evaluates to '' since '' is neither null nor undefined — silently
// breaking the default. A contract address / node URL is never validly empty.
const FULL_NODE = process.env.EXPO_PUBLIC_TRON_FULL_NODE || 'https://api.trongrid.io';

const tronWeb = new TronWeb({ fullHost: FULL_NODE });
const tronWebAny = tronWeb as any;
const PRICE_CACHE_TTL_MS = 60_000;
const PRICE_STALE_TTL_MS = 60 * 60_000;
const PRICE_FEED_TIMEOUT_MS = 6_000;
const USDT_BALANCE_CACHE_TTL_MS = 30_000;
const USDT_BALANCE_STALE_TTL_MS = 5 * 60_000;

let trxUsdCache: { price: number; fetchedAt: number } | null = null;
let trxUsdInflight: Promise<number | null> | null = null;
const usdtBalanceCache = new Map<string, { balance: number; fetchedAt: number }>();
const usdtBalanceInflight = new Map<string, Promise<number>>();

export class MultisigSignaturesRequiredError extends Error {
  constructor(
    public readonly transaction: Record<string, any>,
    public readonly permissionId: number,
    public readonly currentWeight: number,
    public readonly threshold: number,
  ) {
    super(`Additional signatures required (${currentWeight}/${threshold})`);
    this.name = 'MultisigSignaturesRequiredError';
  }
}

export async function assertSufficientMultisigTrxBalance(
  transaction: Record<string, any>,
  client: TronWeb = tronWeb,
): Promise<void> {
  const contract = transaction?.raw_data?.contract?.[0];
  const value = contract?.parameter?.value ?? {};
  const ownerRaw = String(value.owner_address ?? '');
  if (!ownerRaw) throw new Error('multisig_balance_owner_missing');
  const ownerAddress = ownerRaw.startsWith('41') && ownerRaw.length === 42
    ? TronWeb.address.fromHex(ownerRaw)
    : ownerRaw;
  if (!TronWeb.isAddress(ownerAddress)) throw new Error('multisig_balance_owner_invalid');

  const params = await withTimeout<any[]>(
    (client as any).trx.getChainParameters(),
    15_000,
    'multisig_fee_parameters',
  );
  const chainValue = (key: string) => Number(params.find((item) => item.key === key)?.value ?? 0);
  const permissionId = Number(contract?.Permission_id ?? contract?.permission_id ?? 0);
  const signatureCount = Array.isArray(transaction?.signature) ? transaction.signature.length : 0;
  const type = String(contract?.type ?? contract?.parameter?.type_url?.split('.').pop() ?? '');

  let requiredSun = 0;
  if (permissionId > 0 || signatureCount > 1) {
    requiredSun += chainValue('getMultiSignFee');
  }
  if (type === 'TransferContract') {
    requiredSun += Math.max(0, Number(value.amount ?? 0));
  } else if (type === 'AccountPermissionUpdateContract') {
    requiredSun += chainValue('getUpdateAccountPermissionFee');
  } else if (type === 'TriggerSmartContract') {
    requiredSun += Math.max(0, Number(value.call_value ?? 0));
  }

  const balanceSun = await withTimeout<number>(
    client.trx.getBalance(ownerAddress),
    15_000,
    'multisig_trx_balance',
  );
  if (!Number.isFinite(balanceSun) || balanceSun < requiredSun) {
    const requiredTrx = requiredSun / 1_000_000;
    const balanceTrx = Number.isFinite(balanceSun) ? balanceSun / 1_000_000 : 0;
    throw new Error(
      `Insufficient TRX balance. The transaction account needs ${requiredTrx.toFixed(6)} TRX but has ${balanceTrx.toFixed(6)} TRX, including the multi-sign fee.`,
    );
  }
}

/** Races a promise against a timeout so a stuck network call fails loudly instead of hanging the UI forever. */
function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return Promise.race([
    promise,
    new Promise<T>((_, reject) => setTimeout(() => reject(new Error(`${label}_timeout`)), ms)),
  ]);
}

function validPrice(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : null;
}

async function fetchJson(url: string, label: string): Promise<any> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), PRICE_FEED_TIMEOUT_MS);
  try {
    const r = await fetch(url, { signal: controller.signal });
    if (!r.ok) throw new Error(`${label}_${r.status}`);
    return await r.json();
  } finally {
    clearTimeout(timer);
  }
}

async function readTrxUsdPriceFromFeeds(): Promise<number | null> {
  const feeds: Array<() => Promise<number | null>> = [
    async () => {
      const body = await fetchJson('https://api.coingecko.com/api/v3/simple/price?ids=tron&vs_currencies=usd', 'coingecko_trx_price');
      return validPrice(body?.tron?.usd);
    },
    async () => {
      const body = await fetchJson('https://api.binance.com/api/v3/ticker/price?symbol=TRXUSDT', 'binance_trx_price');
      return validPrice(Number(body?.price));
    },
    async () => {
      const body = await fetchJson('https://min-api.cryptocompare.com/data/price?fsym=TRX&tsyms=USD', 'cryptocompare_trx_price');
      return validPrice(body?.USD);
    },
    async () => {
      const body = await fetchJson('https://api.coinpaprika.com/v1/tickers/trx-tron', 'coinpaprika_trx_price');
      return validPrice(body?.quotes?.USD?.price);
    },
  ];

  return new Promise((resolve) => {
    let pending = feeds.length;
    for (const feed of feeds) {
      feed()
        .then((price) => {
          if (price !== null) resolve(price);
        })
        .catch(() => {
          // Other public feeds are still racing.
        })
        .finally(() => {
          pending -= 1;
          if (pending === 0) resolve(null);
        });
    }
  });
}

// Passing the ABI directly (instead of tronWeb.contract().at(address)) skips
// the extra getcontract round-trip TronWeb otherwise does to auto-discover
// it — fewer network calls, and one less thing that can fail/hang.
const USDT_ABI = [
  {
    constant: true,
    inputs: [{ name: '_owner', type: 'address' }],
    name: 'balanceOf',
    outputs: [{ name: 'balance', type: 'uint256' }],
    stateMutability: 'View',
    type: 'Function',
  },
  {
    constant: false,
    inputs: [
      { name: '_to', type: 'address' },
      { name: '_value', type: 'uint256' },
    ],
    name: 'transfer',
    outputs: [{ name: '', type: 'bool' }],
    stateMutability: 'Nonpayable',
    type: 'Function',
  },
];
function trc20Contract(contractAddress: string) {
  return tronWeb.contract(USDT_ABI, contractAddress);
}

function decodeUsdtBalanceHex(hex: string | undefined): number | null {
  if (!hex) return null;
  return Number(BigInt(`0x${hex.replace(/^0x/, '')}`)) / 1_000_000;
}

async function getUsdtBalanceViaTrigger(address: string): Promise<number> {
  const result = await withTimeout<{ constant_result?: string[] }>(
    tronWeb.transactionBuilder.triggerConstantContract(
      USDT_CONTRACT,
      'balanceOf(address)',
      {},
      [{ type: 'address', value: address }],
      address,
    ),
    12_000,
    'usdt_balance_trigger',
  );
  const balance = decodeUsdtBalanceHex(result?.constant_result?.[0]);
  if (balance === null) throw new Error('usdt_balance_trigger_empty');
  return balance;
}

function encodeTronAddressParam(address: string): string {
  return TronWeb.address.toHex(address).replace(/^41/, '').padStart(64, '0');
}

async function getUsdtBalanceViaHttpConstant(address: string): Promise<number> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const r = await fetch(`${FULL_NODE}/wallet/triggerconstantcontract`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      signal: controller.signal,
      body: JSON.stringify({
        contract_address: USDT_CONTRACT,
        function_selector: 'balanceOf(address)',
        parameter: encodeTronAddressParam(address),
        owner_address: address,
        visible: true,
      }),
    });
    if (!r.ok) throw new Error(`usdt_balance_http_${r.status}`);
    const body = await r.json();
    const balance = decodeUsdtBalanceHex(body?.constant_result?.[0]);
    if (balance === null) throw new Error('usdt_balance_http_empty');
    return balance;
  } finally {
    clearTimeout(timer);
  }
}

async function readUsdtBalanceFromFeeds(address: string): Promise<number> {
  const readers = [getUsdtBalanceViaTrigger, getUsdtBalanceViaHttpConstant];
  return new Promise((resolve, reject) => {
    let pending = readers.length;
    let lastError: unknown = null;
    for (const reader of readers) {
      reader(address)
        .then(resolve)
        .catch((error) => {
          lastError = error;
        })
        .finally(() => {
          pending -= 1;
          if (pending === 0) reject(lastError ?? new Error('usdt_balance_failed'));
        });
    }
  });
}

const pendingTransfers = new Map<string, Promise<string>>();

// The read/construct/persist sequence must be single-flight for the same payment.
function withTransferOutbox(key: string, create: () => Promise<string>, onRpcRoute?: (route: TronRpcRoute) => void) {
  const pending = pendingTransfers.get(key);
  if (pending) return pending;
  const run = async () => {
    const raw = await AsyncStorage.getItem(key);
    if (!raw) return create();
    const saved = JSON.parse(raw);
    if (!saved?.txID || !Array.isArray(saved.signature)) throw new Error('Stored transfer is invalid. Contact support before retrying.');
    const { client } = currentTronClient(tronWeb, FULL_NODE);
    const expiry = Number(saved.raw_data?.expiration);
    const expired = expiry <= Date.now();
    const visible = await client.trx.getTransaction(saved.txID).then(tx => tx?.txID === saved.txID).catch(() => false);
    const finalized = expired && !visible ? await expiredTransferInclusion(saved.txID, expiry) : 'unknown';
    if (visible || finalized === 'included') {
      await AsyncStorage.removeItem(key);
      return String(saved.txID);
    }
    if (finalized === 'absent') {
      await AsyncStorage.removeItem(key);
      throw new Error('Try again');
    }
    if (expired) throw new Error('Broadcast status unknown (signed transaction expired before relay broadcast). Transaction ' + saved.txID + '.');
    return broadcastStoredTransfer(saved, key, client, onRpcRoute);
  };
  const result = run().finally(() => { pendingTransfers.delete(key); });
  pendingTransfers.set(key, result);
  return result;
}

export async function sendRegularTrx(to: string, amount: string, signer: WalletSigner, permissionId: number) {
  const network = (process.env.EXPO_PUBLIC_TRON_NETWORK || 'mainnet').toLowerCase();
  const sun = Math.round(Number(amount) * 1_000_000);
  const key = ['tronoxa.trx.outbox.v1', network, signer.address, to, sun, permissionId].join(':');
  return withTransferOutbox(key, () => makeTrxPayment(to, amount, signer, undefined, permissionId, undefined, key));
}

/** Read/build only. No order, signature, outbox write or broadcast. */
export async function previewTrxPayment(to: string, amountTrx: string, owner: string, permissionId: number) {
  const sun = Math.round(Number(amountTrx) * 1_000_000);
  if (!TronWeb.isAddress(to) || !owner || !Number.isSafeInteger(sun) || sun <= 0) throw new Error('invalid_payment');
  const { client, value } = await buildTronWithFallback(tronWeb, FULL_NODE, (builder) => (builder as any).transactionBuilder.sendTrx(
    to, sun, owner, permissionId > 0 ? { permissionId } : {},
  ));
  const tx = value as Record<string, any>;
  const contract = tx.raw_data?.contract?.[0];
  const fields = contract?.parameter?.value;
  if (contract?.type !== 'TransferContract' || tx.raw_data?.contract?.length !== 1
    || fields?.to_address?.toLowerCase() !== TronWeb.address.toHex(to).toLowerCase()
    || fields?.owner_address?.toLowerCase() !== TronWeb.address.toHex(owner).toLowerCase()
    || fields?.amount !== sun || Number(contract.Permission_id ?? contract.permission_id ?? 0) !== permissionId
    || !Number.isSafeInteger(tx.raw_data.expiration) || !tx.raw_data_hex) throw new Error('payment_preview_mismatch');
  return Object.freeze({ to, amountTrx, owner, permissionId, client, unsigned: tx, expires: Number(tx.raw_data.expiration) });
}

export type TrxPaymentPreview = Awaited<ReturnType<typeof previewTrxPayment>>;

export async function sendTrxPayment(
  to: string,
  amountTrx: string,
  signer: WalletSigner,
  onSigned?: SignedTransactionCallback,
  permissionId = 0,
  onRpcRoute?: (route: TronRpcRoute) => void,
  preview?: TrxPaymentPreview,
  onAccepted?: (hash:string, api:'TronGrid'|'PublicNode')=>void,
): Promise<string> {
  return makeTrxPayment(to, amountTrx, signer, onSigned, permissionId, onRpcRoute, undefined, preview, onAccepted);
}

async function makeTrxPayment(
  to: string,
  amountTrx: string,
  signer: WalletSigner,
  onSigned?: SignedTransactionCallback,
  permissionId = 0,
  onRpcRoute?: (route: TronRpcRoute) => void,
  regularOutboxKey?: string,
  preview?: TrxPaymentPreview,
  onAccepted?: (hash:string, api:'TronGrid'|'PublicNode')=>void,
): Promise<string> {
  const sun = Math.round(Number(amountTrx) * 1_000_000);
  if (!TronWeb.isAddress(to) || !Number.isFinite(sun) || sun <= 0) throw new Error('invalid_payment');
  const owner = signer.address;
  if (!owner) throw new Error('invalid_payment_owner');
  if (preview && (preview.to !== to || preview.amountTrx !== amountTrx || preview.owner !== owner
    || preview.permissionId !== permissionId || preview.expires <= Date.now() + 5_000)) {
    throw new Error('payment_preview_mismatch');
  }
  const { client, value: unsigned } = preview ? { client: preview.client, value: preview.unsigned } : await buildTronWithFallback(tronWeb, FULL_NODE, (builder) => (builder as any).transactionBuilder.sendTrx(
    to,
    sun,
    owner,
    permissionId > 0 ? { permissionId } : {},
  ));
  onRpcRoute?.(client === tronWeb ? 'primary' : 'fallback');
  const signed = await signWithPermission(unsigned as any, signer, permissionId, client);
  const txId = String((signed as any)?.txID ?? (unsigned as any)?.txID ?? '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(txId)) throw new Error('transaction_sign_failed');

  // Persist the deterministic signed TXID before the first broadcast attempt.
  // If the node accepts the transaction but its response is lost, recovery can
  // reconcile this exact transaction instead of creating a second payment.
  if (permissionId === 0) await onSigned?.(txId, recoverableSignedTransaction(signed as any, txId));
  if (preview && onSigned && preview.expires <= Date.now() + 3000) throw new Error('energy_not_submitted');
  if (permissionId > 0) await assertSufficientMultisigTrxBalance(signed as any, client);
  if (regularOutboxKey) {
    await AsyncStorage.setItem(regularOutboxKey, JSON.stringify(signed));
    return broadcastStoredTransfer(signed, regularOutboxKey, client, onRpcRoute);
  }
  const result = await broadcastSignedWithFallback(client, signed, txId, onRpcRoute, onAccepted);
  if (!result?.result) throw new Error('trx_broadcast_failed');
  const returnedTxId = String(('txid' in result ? result.txid : undefined) ?? txId).toLowerCase();
  if (returnedTxId !== txId) throw new Error('trx_broadcast_txid_mismatch');
  return txId;
}

async function broadcastSignedWithFallback(client: TronWeb, signed: Record<string, any>, txId: string, onRpcRoute?: (route: TronRpcRoute) => void,
  onAccepted?: (hash:string, api:'TronGrid'|'PublicNode')=>void) {
  function observed(node:TronWeb, response:unknown) {
    if (!onAccepted) return;
    try {
      const ack=response as {result?:boolean;txid?:string};
      if (ack?.result!==true || (ack.txid!==undefined && ack.txid.toLowerCase()!==txId)) return;
      const url=String(node===tronWeb ? FULL_NODE : node.fullNode?.host).replace(/\/+$/,'');
      if (url==='https://api.trongrid.io') onAccepted(txId,'TronGrid');
      if (url==='https://tron-rpc.publicnode.com') onAccepted(txId,'PublicNode');
    } catch { /* Reporting must never turn acceptance into a failed broadcast. */ }
  }
  try {
    const response=await client.trx.sendRawTransaction(signed as any);
    observed(client,response);
    return response;
  } catch (error) {
    const failure = error as { response?: { status?: number }; message?: string } | null;
    const limited = failure?.response?.status === 429 || failure?.message === 'Request failed with status code 429';
    const url = client === tronWeb ? FULL_NODE : client.fullNode?.host;
    if (!url || !secondaryTronNode(url) || !(limited || (backendReachability() === 'down' && isRetryableTronBuildError(error)))) throw error;
    return withTronRelay(url, async (relay) => {
      onRpcRoute?.('fallback');
      const isVisible = async () => {
        try {
          const found = await relay.trx.getTransaction(txId);
          return String(found?.txID ?? '').toLowerCase() === txId;
        } catch { return false; }
      };
      if (await isVisible()) return { result: true, txid: txId };
      if (!(Number(signed.raw_data?.expiration) > Date.now())) {
        throw Object.assign(new Error('Signed transaction expired before relay broadcast'), { code: 'TRON_RELAY_EXPIRED' });
      }
      try {
        const response = await relay.trx.sendRawTransaction(signed as any);
        observed(relay,response);
        if (response?.result || !(await isVisible())) return response;
      } catch (relayError) {
        if (!(await isVisible())) throw relayError;
      }
      return { result: true, txid: txId };
    });
  }
}

export async function sendUsdtTransfer(to: string, amountUsdt: string, signer: WalletSigner): Promise<string> {
  return sendTrc20Transfer(to, amountUsdt, signer, USDT_CONTRACT, 6, 'USDT');
}

// Owned by a single foreground review. Never store approvals, native handles
// or signed transactions. Switching methods may join one in-flight lookup.
export type ReviewPreviews = Map<string,{ until:number; result:Promise<unknown> }>;
export function unsignedPreview<T>(cache:ReviewPreviews|undefined, key:string,
    prepare:()=>Promise<T>, expiration:(value:T)=>number):Promise<T> {
  if (!cache) return prepare();
  const now=Date.now();
  const found=cache.get(key);
  if (found && found.until>now && found.until<=now+60_000) return found.result as Promise<T>;
  const entry={until:now+60_000,result:prepare()};
  cache.set(key,entry);
  entry.result.then(value=>{
    const end=expiration(value);
    entry.until=Number.isFinite(end) ? Math.min(entry.until,end-10_000) : 0;
  }).catch(()=>{ if(cache.get(key)===entry) cache.delete(key); });
  return entry.result;
}

export async function previewUsdtTransfer(owner: string, to: string, amountText: string, continuation = false,
    previews?:ReviewPreviews) {
  const amount = parseTokenUnits(amountText, 6);
  if (!TronWeb.isAddress(to) || !TronWeb.isAddress(owner) || BigInt(amount) <= 0n) throw new Error('invalid_payment');
  const { client, value } = await unsignedPreview(previews,JSON.stringify(['transfer',owner,to,amount]),
    () => buildTronWithFallback(tronWeb, FULL_NODE, builder =>
    builder.transactionBuilder.triggerSmartContract(USDT_CONTRACT, 'transfer(address,uint256)', { feeLimit: 50_000_000 },
      [{ type: 'address', value: to }, { type: 'uint256', value: amount }], owner)),
    reply => Number(reply.value?.transaction?.raw_data?.expiration));
  // Direct and delegated approvals have different lifetimes. Mutate neither
  // the shared unsigned template nor another method's transaction.
  const built:typeof value=JSON.parse(JSON.stringify(value));
  if (!built?.result?.result || !built.transaction) throw new Error('usdt_build_failed');
  if (continuation) {
    // Set the deadline locally on the unsigned preview before native review.
    const raw = built.transaction.raw_data;
    const until = Math.min(raw.timestamp, Date.now() - 3000) + 300_000;
    const extra = Math.floor((until - raw.expiration) / 1000);
    if (!Number.isSafeInteger(extra)) throw new Error('invalid_energy_expiry');
    const builder = client.transactionBuilder as typeof client.transactionBuilder & {
      extendExpiration(tx: typeof built.transaction, seconds: number, options: { txLocal: true }): Promise<typeof built.transaction>;
    };
    if (extra !== 0) built.transaction = await builder.extendExpiration(
      built.transaction, extra, { txLocal: true });
  }
  const tx = built.transaction as any;
  const fields = tx.raw_data?.contract?.[0]?.parameter?.value;
  const calldata = 'a9059cbb' + TronWeb.address.toHex(to).slice(2).padStart(64, '0') + BigInt(amount).toString(16).padStart(64, '0');
  if (!tx.raw_data_hex || !Number.isSafeInteger(tx.raw_data?.expiration)
    || fields?.owner_address?.toLowerCase() !== TronWeb.address.toHex(owner).toLowerCase()
    || fields?.contract_address?.toLowerCase() !== TronWeb.address.toHex(USDT_CONTRACT).toLowerCase()
    || fields?.data?.toLowerCase() !== calldata.toLowerCase()) throw new Error('payment_preview_mismatch');
  return Object.freeze({ client, built, owner, amount, to, payload: String(tx.raw_data_hex), expires: Number(tx.raw_data.expiration) });
}

export type UsdtTransferPreview = Awaited<ReturnType<typeof previewUsdtTransfer>>;

export async function sendTrc20Transfer(
  to: string,
  amountText: string,
  signer: WalletSigner,
  contractAddress: string,
  decimals: number,
  symbol = 'TRC20',
  permissionId = 0,
  onRpcRoute?: (route: TronRpcRoute) => void,
  preview?: UsdtTransferPreview,
): Promise<string> {
  if (!TronWeb.isAddress(contractAddress)) throw new Error(`missing_${symbol.toLowerCase()}_contract`);
  if (!TronWeb.isAddress(to)) throw new Error(`invalid_${symbol.toLowerCase()}_recipient`);
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 30) throw new Error('invalid_token_decimals');

  const amount = parseTokenUnits(amountText, decimals);
  if (BigInt(amount) <= 0n) throw new Error(`invalid_${symbol.toLowerCase()}_transfer`);
  const owner = signer.address;
  if (!owner) throw new Error('invalid_payment_owner');
  const outboxKey = `tronoxa.trc20.outbox.v1:${owner}:${contractAddress}:${to}:${amount}:${permissionId}`;
  return withTransferOutbox(outboxKey, async () => {
    if (preview && (preview.owner !== owner || preview.to !== to || preview.amount !== amount
      || permissionId !== 0 || contractAddress !== USDT_CONTRACT || decimals !== 6 || preview.expires <= Date.now() + 3_000)) {
      throw Object.assign(new Error('E_AUTH_CANCELLED'), { code: 'E_AUTH_CANCELLED' });
    }
    const { client, value: built } = preview ? { client: preview.client, value: preview.built } : await buildTronWithFallback(tronWeb, FULL_NODE, (builder) => builder.transactionBuilder.triggerSmartContract(
      contractAddress,
      'transfer(address,uint256)',
      { feeLimit: 50_000_000, ...(permissionId > 0 ? { permissionId } : {}) },
      [{ type: 'address', value: to }, { type: 'uint256', value: amount }],
      owner,
    ));
    if (!built?.result?.result || !built.transaction) throw new Error(`${symbol.toLowerCase()}_build_failed`);
    onRpcRoute?.(client === tronWeb ? 'primary' : 'fallback');
    const signed = await signWithPermission(built.transaction as any, signer, permissionId, client);
    if (permissionId > 0) await assertSufficientMultisigTrxBalance(signed as any, client);
    await AsyncStorage.setItem(outboxKey, JSON.stringify(signed));
    return broadcastStoredTransfer(signed, outboxKey, client, onRpcRoute);
  }, onRpcRoute);
}

async function broadcastStoredTransfer(transaction: Record<string, any>, outboxKey: string, client: TronWeb = tronWeb, onRpcRoute?: (route: TronRpcRoute) => void): Promise<string> {
  const txid = String(transaction.txID ?? '');
  const wasAccepted = async () => {
    try {
      const found = await (client as any).trx.getTransaction(txid);
      return found?.txID === txid;
    } catch { return false; }
  };
  // Only recovery checks visibility before broadcasting; the normal path sends immediately.
  let result: any;
  try { result = await broadcastSignedWithFallback(client, transaction, txid, onRpcRoute); }
  catch (error) {
    if (await wasAccepted()) { await AsyncStorage.removeItem(outboxKey).catch(() => undefined); return txid; }
    // Expose only bounded transport diagnostics, never a provider response,
    // request config, signature, URL or credential embedded in an error.
    const failure = error as { code?: unknown; response?: { status?: unknown }; message?: unknown } | null;
    const status = Number(failure?.response?.status ?? String(failure?.message ?? '').match(/^Request failed with status code (\d{3})$/)?.[1]);
    const code = String(failure?.code ?? '');
    const detail = code === 'TRON_RELAY_EXPIRED' ? 'signed transaction expired before relay broadcast'
      : Number.isInteger(status) && status >= 100 && status <= 599 ? `HTTP ${status}`
      : /^(ERR_NETWORK|ECONNABORTED|ETIMEDOUT|ECONNRESET)$/.test(code) ? code
      : /^(Network Error|Failed to fetch|Network request failed|socket hang up|timeout of \d+ms exceeded)$/i.test(String(failure?.message ?? '')) ? String(failure?.message)
      : 'unclassified transport error';
    throw new Error(`Broadcast status unknown (${detail}). Transaction ${txid}. Retry checks the same transaction.`);
  }
  if (result?.result) {
    const returned = String(result.txid ?? txid);
    if (returned !== txid) throw new Error('transaction_broadcast_txid_mismatch');
    await AsyncStorage.removeItem(outboxKey).catch(() => undefined);
    return txid;
  }
  if (await wasAccepted()) { await AsyncStorage.removeItem(outboxKey).catch(() => undefined); return txid; }
  const code = String(result?.code ?? '');
  if (code === 'DUP_TRANSACTION_ERROR' || code === 'SERVER_BUSY' || !code) {
    throw new Error(`Broadcast status unknown (${code || 'no response'}). Transaction ${txid}. Retry checks the same transaction.`);
  }
  let detail = String(result?.message ?? '');
  if (/^(?:[0-9a-fA-F]{2})+$/.test(detail)) {
    try { detail = Buffer.from(detail, 'hex').toString('utf8'); } catch { /* Keep provider text. */ }
  }
  await AsyncStorage.removeItem(outboxKey);
  throw new Error(`TRON rejected the transfer: ${code}${detail ? ` — ${detail}` : ''}`);
}

async function signWithPermission(
  transaction: Record<string, any>,
  signer: WalletSigner,
  permissionId: number,
  client: TronWeb = tronWeb,
): Promise<Record<string, any>> {
  const signed = await signNativeTron(transaction, signer, permissionId, client);
  if (typeof signed === 'string') throw new Error('transaction_sign_failed');
  // Retry only the permission lookup. The signed transaction stays identical.
  const readWeight = (node: TronWeb) => (node as any).trx.getSignWeight(signed);
  const url = client === tronWeb ? FULL_NODE : client.fullNode?.host;
  const weight = url && secondaryTronNode(url)
    ? (await buildTronWithFallback(client, url, readWeight)).value
    : await readWeight(client);
  const currentWeight = Number(weight.current_weight ?? 0);
  const threshold = Number(weight.permission?.threshold ?? 0);
  if (threshold > 0 && currentWeight < threshold) {
    throw new MultisigSignaturesRequiredError(signed as any, permissionId, currentWeight, threshold);
  }
  return signed as any;
}

function parseTokenUnits(value: string, decimals: number): string {
  const normalized = value.trim();
  if (!/^\d+(?:\.\d+)?$/.test(normalized)) throw new Error('invalid_token_amount');
  const [whole, fraction = ''] = normalized.split('.');
  if (fraction.length > decimals) throw new Error('too_many_decimal_places');
  const units = `${whole}${fraction.padEnd(decimals, '0')}`.replace(/^0+(?=\d)/, '');
  return units || '0';
}

/** TRX balance in TRX (not sun). Unactivated/unfunded addresses read as 0. */
export async function getTrxBalance(address: string): Promise<number> {
  if (!TronWeb.isAddress(address)) return 0;
  const sun = await withTimeout<number>(tronWeb.trx.getBalance(address), 15_000, 'trx_balance');
  return sun / 1_000_000;
}

/**
 * USDT (TRC20, 6 decimals) balance. Returns 0 if the contract isn't configured.
 * Uses triggerConstantContract directly (the raw, well-documented call every
 * higher-level `contract().method().call()` wrapper ultimately makes) instead
 * of TronWeb's ABI-bound contract object, to rule out any issue in that
 * dynamic method-binding layer.
 */
export async function getUsdtBalance(address: string): Promise<number> {
  if (!USDT_CONTRACT || !TronWeb.isAddress(address)) return 0;
  const now = Date.now();
  const cached = usdtBalanceCache.get(address);
  if (cached && now - cached.fetchedAt < USDT_BALANCE_CACHE_TTL_MS) return cached.balance;

  let inflight = usdtBalanceInflight.get(address);
  if (!inflight) {
    inflight = readUsdtBalanceFromFeeds(address)
      .then((balance) => {
        usdtBalanceCache.set(address, { balance, fetchedAt: Date.now() });
        return balance;
      })
      .finally(() => {
        usdtBalanceInflight.delete(address);
      });
    usdtBalanceInflight.set(address, inflight);
  }

  try {
    return await inflight;
  } catch (error) {
    if (cached && now - cached.fetchedAt < USDT_BALANCE_STALE_TTL_MS) return cached.balance;
    throw error;
  }
}

const genericBalanceCache = new Map<string, { balance: number; fetchedAt: number }>();
const genericBalanceInflight = new Map<string, Promise<number>>();

/**
 * Generic TRC20 balanceOf reader for any token contract, reusing the same
 * dual trigger+HTTP racing and caching strategy as getUsdtBalance.
 */
export async function getTrc20Balance(contractAddress: string, address: string, decimals: number): Promise<number> {
  if (!contractAddress || !TronWeb.isAddress(address)) return 0;
  const cacheKey = `${contractAddress}:${address}`;
  const now = Date.now();
  const cached = genericBalanceCache.get(cacheKey);
  if (cached && now - cached.fetchedAt < USDT_BALANCE_CACHE_TTL_MS) return cached.balance;

  async function viaTrigger(): Promise<number> {
    const result = await withTimeout<{ constant_result?: string[] }>(
      tronWeb.transactionBuilder.triggerConstantContract(
        contractAddress,
        'balanceOf(address)',
        {},
        [{ type: 'address', value: address }],
        address,
      ),
      12_000,
      'trc20_balance_trigger',
    );
    const hex = result?.constant_result?.[0];
    if (!hex) throw new Error('trc20_balance_trigger_empty');
    return Number(BigInt(`0x${hex.replace(/^0x/, '')}`)) / 10 ** decimals;
  }

  async function viaHttp(): Promise<number> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12_000);
    try {
      const r = await fetch(`${FULL_NODE}/wallet/triggerconstantcontract`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          contract_address: contractAddress,
          function_selector: 'balanceOf(address)',
          parameter: encodeTronAddressParam(address),
          owner_address: address,
          visible: true,
        }),
      });
      if (!r.ok) throw new Error(`trc20_balance_http_${r.status}`);
      const body = await r.json();
      const hex = body?.constant_result?.[0];
      if (!hex) throw new Error('trc20_balance_http_empty');
      return Number(BigInt(`0x${hex.replace(/^0x/, '')}`)) / 10 ** decimals;
    } finally {
      clearTimeout(timer);
    }
  }

  let inflight = genericBalanceInflight.get(cacheKey);
  if (!inflight) {
    inflight = new Promise<number>((resolve, reject) => {
      const readers = [viaTrigger, viaHttp];
      let pending = readers.length;
      let lastError: unknown = null;
      for (const reader of readers) {
        reader()
          .then(resolve)
          .catch((error) => {
            lastError = error;
          })
          .finally(() => {
            pending -= 1;
            if (pending === 0) reject(lastError ?? new Error('trc20_balance_failed'));
          });
      }
    })
      .then((balance) => {
        genericBalanceCache.set(cacheKey, { balance, fetchedAt: Date.now() });
        return balance;
      })
      .finally(() => {
        genericBalanceInflight.delete(cacheKey);
      });
    genericBalanceInflight.set(cacheKey, inflight);
  }

  try {
    return await inflight;
  } catch (error) {
    if (cached && now - cached.fetchedAt < USDT_BALANCE_STALE_TTL_MS) return cached.balance;
    throw error;
  }
}

/** Spot TRX/USD price. Uses multiple public feeds, then a short-lived stale cache if every feed is unreachable. */
export async function getTrxUsdPrice(): Promise<number | null> {
  const now = Date.now();
  if (trxUsdCache && now - trxUsdCache.fetchedAt < PRICE_CACHE_TTL_MS) return trxUsdCache.price;

  if (!trxUsdInflight) {
    trxUsdInflight = readTrxUsdPriceFromFeeds()
      .then((price) => {
        if (price !== null) trxUsdCache = { price, fetchedAt: Date.now() };
        return price;
      })
      .finally(() => {
        trxUsdInflight = null;
      });
  }

  const price = await trxUsdInflight;
  if (price !== null) return price;
  if (trxUsdCache && now - trxUsdCache.fetchedAt < PRICE_STALE_TTL_MS) return trxUsdCache.price;
  return null;
}

export interface AccountResources {
  bandwidthUsed: number;
  bandwidthLimit: number;
  energyUsed: number;
  energyLimit: number;
}

/** Real bandwidth/energy usage and limits for the account, straight from the chain. */
export async function getAccountResources(address: string): Promise<AccountResources> {
  if (!TronWeb.isAddress(address)) {
    return { bandwidthUsed: 0, bandwidthLimit: 0, energyUsed: 0, energyLimit: 0 };
  }
  const r = await withTimeout(tronWeb.trx.getAccountResources(address), 15_000, 'account_resources');
  const freeUsed = r?.freeNetUsed ?? 0;
  const freeLimit = r?.freeNetLimit ?? 0;
  const stakedUsed = r?.NetUsed ?? 0;
  const stakedLimit = r?.NetLimit ?? 0;
  return {
    bandwidthUsed: freeUsed + stakedUsed,
    bandwidthLimit: freeLimit + stakedLimit,
    energyUsed: r?.EnergyUsed ?? 0,
    energyLimit: r?.EnergyLimit ?? 0,
  };
}
