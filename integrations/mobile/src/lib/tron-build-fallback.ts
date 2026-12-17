import { TronWeb } from 'tronweb';
import { backendReachability, isBackendOffline } from './backend-availability';
import { directTronNode, secondaryTronNode } from './tron-nodes';

export type TronRpcRoute = 'primary' | 'fallback';

const RETRYABLE_HTTP = new Set([408, 429, 500, 502, 503, 504]);

export function isRetryableTronBuildError(error: unknown): boolean {
  const value = error as { message?: unknown; response?: { status?: unknown }; code?: unknown } | null;
  const message = String(value?.message ?? error ?? '').replace(/^Unable to get params:\s*/i, '');
  // A deterministic rejection must never turn into a second attempt.
  if (/insufficient|balance|permission|signature|invalid|CONTRACT_VALIDATE_ERROR|SIGERROR|BANDWITH_ERROR|NOT_ENOUGH_RESOURCE/i.test(message)) return false;
  const status = Number(value?.response?.status ?? message.match(/^Request failed with status code (\d{3})$/i)?.[1]);
  if (Number.isFinite(status)) return RETRYABLE_HTTP.has(status);
  return /^(ERR_NETWORK|ECONNABORTED|ETIMEDOUT|ECONNRESET)$/.test(String(value?.code ?? ''))
    || /^(Network Error|Failed to fetch|Network request failed|timeout of \d+ms exceeded|socket hang up)$/i.test(message)
    || /^(The key exceeds the frequency limit|Too Many Requests|SERVER_BUSY|Rate limit exceeded)[.!]?$/i.test(message);
}

export function currentTronClient(primary: TronWeb, primaryUrl: string) {
  if (backendReachability() !== 'down') return { client: primary, url: primaryUrl };
  const url = directTronNode(primaryUrl);
  return { client: url === primaryUrl.replace(/\/+$/, '') ? primary : new TronWeb({ fullHost: url }), url };
}

export async function withTronRelay<T>(primaryUrl: string, operation: (node: TronWeb) => Promise<T>): Promise<T> {
  const secondary = secondaryTronNode(primaryUrl);
  if (!secondary) throw new Error('TRON fallback unavailable');
  const independent = () => operation(new TronWeb({ fullHost: secondary }));
  if (backendReachability() === 'down') return independent();
  const base = process.env.EXPO_PUBLIC_API_URL || 'https://api.tronoxa.com/api/v1';
  try {
    return await operation(new TronWeb({ fullHost: base.replace(/\/+$/, '') + '/tron-rpc' }));
  } catch (error) {
    if (!isRetryableTronBuildError(error) || !(await isBackendOffline())) throw error;
    return independent();
  }
}

/** Only pass an unsigned builder here. Signing and broadcasting stay outside the retry. */
export async function buildTronWithFallback<T>(
  primary: TronWeb,
  primaryUrl: string,
  build: (client: TronWeb) => Promise<T>,
): Promise<{ client: TronWeb; value: T }> {
  const { client, url } = currentTronClient(primary, primaryUrl);
  try {
    return { client, value: await build(client) };
  } catch (error) {
    if (!secondaryTronNode(url) || !isRetryableTronBuildError(error)) throw error;
    return withTronRelay(url, async (fallback) => ({ client: fallback, value: await build(fallback) }));
  }
}

export async function readTronDuringOutage<T>(primary: TronWeb, url: string, read: (client: TronWeb) => Promise<T>) {
  return backendReachability() === 'down' ? (await buildTronWithFallback(primary, url, read)).value : read(primary);
}
