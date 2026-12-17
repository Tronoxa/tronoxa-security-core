const MAINNET = 'https://api.trongrid.io';
const PUBLIC_MAINNET = 'https://tron-rpc.publicnode.com';

export function directTronNode(configured = process.env.EXPO_PUBLIC_TRON_FULL_NODE) {
  const network = (process.env.EXPO_PUBLIC_TRON_NETWORK || 'mainnet').trim().toLowerCase();
  const nodes: Record<string, string> = {
    mainnet: MAINNET, nile: 'https://nile.trongrid.io', shasta: 'https://api.shasta.trongrid.io',
  };
  const url = configured?.replace(/\/+$/, '');
  const api = process.env.EXPO_PUBLIC_API_URL || 'https://api.tronoxa.com/api/v1';
  if (url && new URL(url).origin !== new URL(api).origin && new URL(url).hostname !== 'api.tronoxa.com') {
    if (url === MAINNET && network !== 'mainnet') {
      if (!nodes[network]) throw new Error('Unknown TRON network');
      return nodes[network];
    }
    return url;
  }
  if (!nodes[network]) throw new Error('Unknown TRON network');
  return nodes[network];
}

export function secondaryTronNode(url: string) {
  return url.replace(/\/+$/, '') === MAINNET
    && (process.env.EXPO_PUBLIC_TRON_NETWORK || 'mainnet').trim().toLowerCase() === 'mainnet'
    ? PUBLIC_MAINNET : null;
}


type Inclusion = 'included' | 'absent' | 'unknown';

async function finalizedInclusion(base: string, id: string, expiry: number): Promise<Inclusion> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5_000);
  async function read(method: string, body: object) {
    const res = await fetch(base + '/walletsolidity/' + method, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body), signal: controller.signal,
    });
    if (!res.ok) throw new Error('Finalized read unavailable');
    return res.json();
  }
  try {
    const head = await read('getnowblock', {});
    if (!/^[0-9a-f]{64}$/i.test(head?.blockID ?? '') ||
      !(Number(head.block_header?.raw_data?.timestamp) > expiry)) return 'unknown';
    const tx = await read('gettransactionbyid', { value: id });
    if (tx?.txID === id) return 'included';
    return tx && typeof tx === 'object' && !Array.isArray(tx) && Object.keys(tx).length === 0
      ? 'absent' : 'unknown';
  } catch {
    return 'unknown';
  } finally { clearTimeout(timer); }
}

export async function expiredTransferInclusion(id: string, expiry: number): Promise<Inclusion> {
  const primary = directTronNode();
  // Require two independent finalized indexes to agree before releasing an uncertain payment.
  if (!secondaryTronNode(primary) || !Number.isSafeInteger(expiry) || !/^[0-9a-f]{64}$/i.test(id)) return 'unknown';
  const reads = await Promise.all([
    finalizedInclusion(primary, id, expiry),
    finalizedInclusion('https://tron-solidity-rpc.publicnode.com', id, expiry),
  ]);
  if (reads.includes('included')) return 'included';
  return reads.every(r => r === 'absent') ? 'absent' : 'unknown';
}
