import { TronWeb } from 'tronweb';

export type TronRpcRoute = 'primary' | 'fallback';

// Public address only. Upstream credentials belong to the backend.
const RELAY = 'https://api.tronoxa.com/api/v1/tron-rpc';

export function canUseRelay(primaryUrl: string): boolean {
  const api = (process.env.EXPO_PUBLIC_API_URL || 'https://api.tronoxa.com/api/v1').replace(/\/+$/, '');
  return primaryUrl.replace(/\/+$/, '') === 'https://api.trongrid.io'
    && (process.env.EXPO_PUBLIC_TRON_NETWORK || 'mainnet').toLowerCase() === 'mainnet'
    && api + '/tron-rpc' === RELAY;
}

export function relayClient(): TronWeb {
  return new TronWeb({ fullHost: RELAY });
}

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

/** Only for unsigned builds and read-only lookups. Never sign or broadcast inside the retry. */
export async function buildTronWithFallback<T>(
  primary: TronWeb,
  primaryUrl: string,
  build: (client: TronWeb) => Promise<T>,
): Promise<{ client: TronWeb; value: T }> {
  try {
    return { client: primary, value: await build(primary) };
  } catch (error) {
    // The existing relay is mainnet. Never redirect Nile, Shasta or custom nodes to it.
    if (!canUseRelay(primaryUrl) || !isRetryableTronBuildError(error)) throw error;
    const client = relayClient();
    // One fallback for this transaction only. No shared provider mutation or retry loop.
    return { client, value: await build(client) };
  }
}
