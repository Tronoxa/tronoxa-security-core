import type { JsonRpcTransport } from '@tronoxa/bsc-core';
import { BSC_MAINNET_PUBLIC_RPC as MAINNET_RPC_URL } from './network-config';
import { fetchWithDeviceSession, noteDirectPayment } from '../lib/api';
import { gatewayUnavailable, isBackendOffline, noteChainReachable } from '../lib/backend-availability';

// Official BNB Chain mainnet endpoint. Device-session credentials belong only on our relay.
const RELAY_ATTEMPT_MS = 9_000;
class RelayUnreachable extends Error {}

const ALLOWED_METHODS = new Set([
  'eth_chainId',
  'eth_blockNumber',
  'eth_getBlockByNumber',
  'eth_getBalance',
  'eth_getTransactionCount',
  'eth_gasPrice',
  'eth_maxPriorityFeePerGas',
  'eth_estimateGas',
  'eth_call',
  'eth_getTransactionReceipt',
  'eth_getTransactionByHash',
  'eth_sendRawTransaction',
  'nr_getTransactionByAddress',
]);
const ALLOWED_HISTORY_PAGE_SIZES = new Set(['0x1e', '0x64']);

type AuthenticatedFetch = (url: string, init: RequestInit) => Promise<Response>;

export function resolveBscRelayUrl(
  apiBaseUrl = process.env.EXPO_PUBLIC_API_URL ?? 'https://api.tronoxa.com/api/v1',
  route: 'read' | 'broadcast' = 'read',
): string {
  const parsed = new URL(apiBaseUrl);
  const local = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  if (parsed.protocol !== 'https:' && !local) throw new Error('bsc_relay_https_required');
  if (parsed.username || parsed.password) throw new Error('bsc_relay_embedded_credentials_rejected');
  parsed.search = '';
  parsed.hash = '';
  parsed.pathname = `${parsed.pathname.replace(/\/+$/, '')}/bsc-rpc/${route}`;
  return parsed.toString();
}

export class TronoxaBscRelayTransport implements JsonRpcTransport {
  readonly name = 'tronoxa-authenticated-mainnet-relay';
  readonly #readUrl: string;
  readonly #broadcastUrl: string;
  readonly #fetcher: AuthenticatedFetch;
  #requestId = 0;
  #readRelayFailed = false;

  constructor(
    apiBaseUrl?: string,
    fetcher: AuthenticatedFetch = fetchWithDeviceSession,
  ) {
    this.#readUrl = resolveBscRelayUrl(apiBaseUrl, 'read');
    this.#broadcastUrl = resolveBscRelayUrl(apiBaseUrl, 'broadcast');
    this.#fetcher = fetcher;
  }

  async request(
    method: string,
    params: readonly unknown[],
    signal?: AbortSignal,
  ): Promise<unknown> {
    if (!ALLOWED_METHODS.has(method)) throw new Error('bsc_relay_method_not_allowed');
    validateSensitiveRequest(method, params);
    const isBroadcast = method === 'eth_sendRawTransaction';
    const isIndexedHistory = method === 'nr_getTransactionByAddress';
    if (signal?.aborted) throw new Error('bsc_relay_aborted');
    if (!isBroadcast && !isIndexedHistory && this.#readRelayFailed && await isBackendOffline()) {
      return this.#requestDirect(method, params, signal);
    }
    if (!isBroadcast) this.#readRelayFailed = false;
    try {
      const url = isBroadcast ? this.#broadcastUrl : this.#readUrl;
      return await requestRelayWithDeadline((relaySignal) => (
        this.#call(url, this.#fetcher, method, params, relaySignal)
      ), signal);
    } catch (error) {
      if (!(error instanceof RelayUnreachable) || isIndexedHistory || signal?.aborted
        || !await isBackendOffline(true)) throw error;
      if (!isBroadcast) this.#readRelayFailed = true;
      // Broadcasting always tries the relay first and retains the exact signed payload.
      return this.#requestDirect(method, params, signal);
    }
  }

  async #requestDirect(method: string, params: readonly unknown[], signal?: AbortSignal): Promise<unknown> {
    if (signal?.aborted) throw new Error('bsc_relay_aborted');
    const chain = await this.#call(MAINNET_RPC_URL, fetch, 'eth_chainId', [], signal);
    if (chain !== '0x38') throw new Error('bsc_fallback_chain_mismatch');
    noteChainReachable();
    if (method === 'eth_chainId') return chain;
    const result=await this.#call(MAINNET_RPC_URL, fetch, method, params, signal);
    if (method === 'eth_sendRawTransaction') {
      try { noteDirectPayment?.(result,'BNB Chain'); } catch { /* optional diagnostics */ }
    }
    return result;
  }

  async #call(
    url: string, fetcher: AuthenticatedFetch, method: string, params: readonly unknown[], signal?: AbortSignal,
  ): Promise<unknown> {
    const id = ++this.#requestId;
    const response = await fetcher(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
      ...(url === MAINNET_RPC_URL ? { credentials: 'omit', redirect: 'error' } as const : {}),
      signal,
    });
    if (!response.ok) {
      if (gatewayUnavailable(response.status)) {
        const detail = await response.json().catch(() => null);
        // Our relay returns structured JSON for configuration, policy and provider errors.
        if (!detail?.code && !detail?.error && detail?.statusCode !== response.status) {
          throw new RelayUnreachable('bsc_relay_unavailable');
        }
      }
      throw new Error('bsc_relay_rejected');
    }
    const payload = await response.json().catch(() => { throw new Error('bsc_relay_response_invalid'); });
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new Error('bsc_relay_response_invalid');
    }
    const envelope = payload as Record<string, unknown>;
    if (
      envelope.jsonrpc !== '2.0'
      || envelope.id !== id
      || envelope.error
      || !Object.prototype.hasOwnProperty.call(envelope, 'result')
    ) throw new Error('bsc_relay_response_invalid');
    return envelope.result;
  }
}

async function requestRelayWithDeadline<T>(
  request: (signal: AbortSignal) => Promise<T>, signal?: AbortSignal,
): Promise<T> {
  const controller = new AbortController();
  const cancel = () => controller.abort();
  signal?.addEventListener('abort', cancel);
  const timeout = setTimeout(cancel, RELAY_ATTEMPT_MS);
  try {
    return await request(controller.signal);
  } catch (error) {
    const expired = controller.signal.aborted && error instanceof Error
      && (error.name === 'AbortError' || error.message === 'bsc_relay_aborted');
    if (!signal?.aborted && (expired || error instanceof TypeError
      || (error instanceof Error && /^(Network request failed|device_session_unavailable)$/i.test(error.message)))) {
      throw new RelayUnreachable('bsc_relay_unavailable');
    }
    throw error;
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener('abort', cancel);
  }
}

function validateSensitiveRequest(method: string, params: readonly unknown[]): void {
  if (method === 'eth_getBlockByNumber') {
    if (params.length !== 2 || params[0] !== 'finalized' || params[1] !== false) {
      throw new Error('bsc_relay_params_invalid');
    }
    return;
  }
  if (method === 'eth_sendRawTransaction') {
    if (
      params.length !== 1
      || typeof params[0] !== 'string'
      || !/^0x[0-9a-fA-F]+$/.test(params[0])
      || params[0].length > 300_002
    ) throw new Error('bsc_relay_params_invalid');
    return;
  }
  if (method !== 'nr_getTransactionByAddress') return;
  if (params.length !== 1 || !params[0] || typeof params[0] !== 'object' || Array.isArray(params[0])) {
    throw new Error('bsc_relay_params_invalid');
  }
  const query = params[0] as Record<string, unknown>;
  if (
    !Array.isArray(query.category)
    || query.category.length < 1
    || query.category.some((value) => value !== 'external' && value !== '20')
    || query.addressType !== null
    || typeof query.address !== 'string'
    || !/^0x[0-9a-fA-F]{40}$/.test(query.address)
    || query.order !== 'desc'
    || typeof query.maxCount !== 'string'
    || !ALLOWED_HISTORY_PAGE_SIZES.has(query.maxCount)
  ) throw new Error('bsc_relay_params_invalid');
}
