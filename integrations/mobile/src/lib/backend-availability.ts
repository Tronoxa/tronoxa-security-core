import { BSC_FEATURE_FLAGS } from '../bsc/feature-flags';
import { BSC_MAINNET_PUBLIC_RPC, getBscMobileReadConfig } from '../bsc/network-config';
import { directTronNode } from './tron-nodes';

export const BACKEND_BASE = process.env.EXPO_PUBLIC_API_URL ?? 'https://api.tronoxa.com/api/v1';

type Reachability = 'unknown' | 'up' | 'down';
let state: Reachability = 'unknown';
let lastCheck = 0;
let pending: Promise<boolean> | undefined;
const subscribers = new Set<() => void>();

export function backendReachability(): Reachability {
  return state;
}

export function subscribeBackendReachability(listener: () => void) {
  subscribers.add(listener);
  return () => { subscribers.delete(listener); };
}

async function withTimeout<T>(timeoutMs: number, read: (signal: AbortSignal) => Promise<T>) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await read(controller.signal);
  } finally {
    clearTimeout(timer);
  }
}

// Gateway errors include origin connection, DNS and TLS failures reported by CDNs.
export function gatewayUnavailable(status: number) {
  return status === 408 || [502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 530].includes(status);
}

async function probe(path: string, valid: (data: any) => boolean): Promise<Reachability> {
  try {
    return await withTimeout(3_000, async signal => {
      const res = await fetch(`${BACKEND_BASE}/${path}?check=${Date.now()}`, { signal });
      if (gatewayUnavailable(res.status)) {
        // Nest returns structured errors for disabled services and other policy decisions.
        // A gateway generally returns HTML or an empty response when it cannot reach the service.
        const error = await res.json().catch(() => null);
        return error?.statusCode === res.status ? 'unknown' : 'down';
      }
      if (!res.ok) return 'unknown';
      return valid(await res.json()) ? 'up' : 'unknown';
    });
  } catch (error) {
    return error instanceof SyntaxError ? 'unknown' : 'down';
  }
}

export function isBackendOffline(force = false): Promise<boolean> {
  if (pending) return pending;
  if (!force && Date.now() - lastCheck < 3_000) return Promise.resolve(state === 'down');
  pending = probe('health', data => data?.ok === true).then(async health => {
    // A broken health route alone should never switch an otherwise working wallet.
    if (health === 'down') return probe('quotes/energy-price', data => Array.isArray(data?.packages));
    return health;
  }).then(next => {
    lastCheck = Date.now();
    if (state !== next) {
      state = next;
      for (const listener of subscribers) listener();
    }
    return next === 'down';
  }).finally(() => { pending = undefined; });
  return pending;
}

class BackendUnavailable extends Error {}

export function isBackendUnavailable(error: unknown): boolean {
  return error instanceof BackendUnavailable;
}

/** Only idempotent reads use this path. A business rejection must reach its caller intact. */
export async function readBackendJson<T>(
  url: string, failure: string, timeoutMs = 8_000, headers?: Record<string, string>,
): Promise<T> {
  let outageCandidate = false;
  try {
    return await withTimeout(timeoutMs, async signal => {
      let response: Response;
      try {
        response = await fetch(url, headers ? { signal, headers } : { signal });
      } catch (error) {
        outageCandidate = true;
        throw error;
      }
      if (!response.ok) {
        outageCandidate = gatewayUnavailable(response.status);
        if (outageCandidate) {
          const detail = await response.json().catch(() => null);
          if (detail?.statusCode === response.status || detail?.code || detail?.error) outageCandidate = false;
        }
        throw new Error(failure);
      }
      try {
        return await response.json() as T;
      } catch (error) {
        outageCandidate = signal.aborted || (error instanceof TypeError);
        throw error;
      }
    });
  } catch (error) {
    if (outageCandidate && await isBackendOffline(true)) throw new BackendUnavailable(failure);
    throw error;
  }
}

let lastChainResponse = 0;
const chainListeners = new Set<() => void>();
export function noteChainReachable() {
  lastChainResponse = Date.now();
  for (const listener of chainListeners) listener();
}
export function subscribeChainReachable(listener: () => void) {
  chainListeners.add(listener);
  return () => { chainListeners.delete(listener); };
}

export async function internetReachable(): Promise<boolean> {
  const [backend, general] = await Promise.all([
    isBackendOffline().then(() => backendReachability() === 'up'),
    withTimeout(4_000, async signal => {
      const response = await fetch(`https://connectivitycheck.gstatic.com/generate_204?check=${Date.now()}`, { signal });
      return response.status === 204;
    }).catch(() => false),
  ]);
  if (backend || general || Date.now() - lastChainResponse < 10_000) return true;
  // A carrier may block the generic probe while the wallet can still reach a chain.
  const tronProbe = withTimeout(3_000, async signal => {
    const block = await fetch(`${directTronNode()}/wallet/getnowblock`, { signal });
    return block.ok && typeof (await block.json())?.blockID === 'string';
  }).catch(() => false);
  if (!BSC_FEATURE_FLAGS.enabled) return tronProbe;
  const bscProbe = withTimeout(3_000, async signal => {
    const config = getBscMobileReadConfig();
    const url = config.chainId === 56 ? BSC_MAINNET_PUBLIC_RPC : config.rpcUrls[0];
    const response = await fetch(url, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, signal, credentials: 'omit',
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
    });
    return response.ok && (await response.json())?.result === '0x' + config.chainId.toString(16);
  }).catch(() => false);
  return (await Promise.all([tronProbe, bscProbe])).some(Boolean);
}
