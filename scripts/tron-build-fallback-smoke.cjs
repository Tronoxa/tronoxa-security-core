const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const { TronWeb: RealTronWeb } = require('tronweb');

const { randomBytes } = require('node:crypto');
const key = randomBytes(32).toString('hex');
const mnemonic = require('bip39').generateMnemonic();
const derived = RealTronWeb.fromMnemonic(mnemonic, "m/44'/195'/0'/0/0").privateKey.replace(/^0x/, '');
const marker = randomBytes(28).toString('hex');
let leaks = 0;
function checkWire(value) {
  const json = JSON.stringify(value);
  if ([marker, key, mnemonic, derived].some(secret => json.includes(secret))
      || /TRON-PRO-API-KEY|authorization|privateKey|mnemonic/i.test(json)) {
    leaks++;
    throw new Error('Secret or authentication field on RPC boundary');
  }
}
const owner = RealTronWeb.address.fromPrivateKey(key);
const recipient = RealTronWeb.address.fromPrivateKey(randomBytes(32).toString('hex'));
const token = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
const primary = 'https://api.trongrid.io';
const relay = 'https://api.tronoxa.com/api/v1/tron-rpc';
const header = { ref_block_bytes: '0001', ref_block_hash: '0011223344556677', timestamp: Date.now(), expiration: Date.now() + 60000 };

function fixture(options = {}) {
  const events = [], instances = [];
  class TronWeb extends RealTronWeb {
    constructor(config) {
      checkWire(config);
      assert.deepEqual(Object.keys(config), ['fullHost']);
      super(config);
      instances.push(this);
      const host = config.fullHost;
      const sign = this.trx.sign.bind(this.trx);
      this.trx.sign = async (...args) => {
        events.push({ host, method: 'SIGN' });
        if (options.signError) throw options.signError;
        return sign(...args);
      };
      this.fullNode.request = async (method, body, verb) => {
        checkWire({host, method, body, verb, headers: this.fullNode.headers});
        events.push({ host, method, body, verb });
        assert.equal(verb, 'post');
        const build = ['wallet/getblock', 'wallet/triggersmartcontract'].includes(method);
        if (build && host === primary && options.primaryError) throw options.primaryError;
        if (build && host === relay && options.fallbackError) throw options.fallbackError;
        if (method === 'wallet/getblock') return {
          blockID: '00000000000000010011223344556677' + '0'.repeat(32),
          block_header: { raw_data: { number: 1, timestamp: header.timestamp } },
        };
        if (method === 'wallet/triggersmartcontract') {
          const local = new RealTronWeb({ fullHost: primary });
          local.fullNode.request = () => { throw new Error('Unexpected real network request'); };
          return local.transactionBuilder.triggerSmartContract(token, 'transfer(address,uint256)',
            { feeLimit: 50000000, txLocal: true, blockHeader: header },
            [{ type: 'address', value: options.tamper ? owner : recipient }, { type: 'uint256', value: '2500000' }], owner);
        }
        if (method === 'wallet/getsignweight') {
          if (host === primary && options.primaryWeightError) throw options.primaryWeightError;
          return { current_weight: 1, permission: { threshold: 1 } };
        }
        if (method === 'wallet/broadcasttransaction') {
          if (host === primary && options.primaryBroadcastError) throw options.primaryBroadcastError;
          if (options.broadcastError) throw options.broadcastError;
          if (options.reject) return { result: false, code: 'SIGERROR' };
          return { result: true, txid: options.mismatch ? '0'.repeat(64) : body.txID };
        }
        if (method === 'wallet/gettransactionbyid') {
          if (host === relay && options.visibleOnRelay) return { txID: body.value };
          throw new Error('Transaction not found');
        }
        throw new Error(`Unexpected RPC ${host} ${method}`);
      };
    }
  }
  const cache = new Map();
  function load(name) {
    if (cache.has(name)) return cache.get(name);
    const source = fs.readFileSync(path.join(__dirname, '../src/signing', name + '.ts'), 'utf8');
    const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true } }).outputText;
    const module = { exports: {} };
    const mockedRequire = (id) => {
      if (id === 'tronweb') return { ...require('tronweb'), TronWeb };
      if (id === '../wallet/types') return { TRON_DERIVATION_PATH: "m/44'/195'/0'/0/0" };
      if (id === '../wallet/assets') return { USDT_CONTRACT: token };
      if (id.startsWith('./')) return load(id.slice(2));
      return require(id);
    };
    new Function('require', 'module', 'exports', js)(mockedRequire, module, module.exports);
    cache.set(name, module.exports);
    return module.exports;
  }
  return { api: load('tron-transactions'), helper: load('tron-build-fallback'), events, instances };
}

async function main() {
  process.env.EXPO_PUBLIC_TRON_FULL_NODE = primary;
  process.env.EXPO_PUBLIC_TRON_NETWORK = 'mainnet';
  delete process.env.EXPO_PUBLIC_API_URL;
  for (const name of ['TRON_API_KEY','TRON_RPC_PRIMARY_API_KEY','TRON_RPC_SECONDARY_API_KEY']) process.env[name] = marker;
  const normal = fixture();
  let route;
  await normal.api.sendTrxPayment(recipient, '2.5', key, undefined, 0, (r) => { route = r; });
  assert.equal(route, 'primary');
  assert.equal(normal.instances.length, 1);
  assert(normal.events.every((e) => e.host === primary));

  // The two incident fixes must both execute in the runtime we publish.
  const limited = Object.assign(new Error('Request failed with status code 429'), { response: { status: 429 } });
  const weightLimited = fixture({ primaryWeightError: limited });
  await weightLimited.api.sendTrxPayment(recipient, '2.5', key);
  const weightReads = weightLimited.events.filter((e) => e.method === 'wallet/getsignweight');
  assert.deepEqual(weightReads.map((e) => e.host), [primary, relay]);
  assert.deepEqual(weightReads[0].body, weightReads[1].body, 'retry must inspect the identical transaction');
  assert.equal(weightLimited.events.filter((e) => e.method === 'SIGN').length, 1);

  const bothLimited = fixture({ primaryWeightError: limited, primaryBroadcastError: limited });
  const recoveredId = await bothLimited.api.sendTrxPayment(recipient, '2.5', key, undefined, 0, (r) => { route = r; });
  const broadcasts = bothLimited.events.filter((e) => e.method === 'wallet/broadcasttransaction');
  assert.deepEqual(broadcasts.map((e) => e.host), [primary, relay]);
  assert.deepEqual(broadcasts[0].body, broadcasts[1].body, 'fallback must not create a second payment');
  assert.equal(recoveredId, broadcasts[0].body.txID);
  assert.equal(route, 'fallback');
  assert.equal(bothLimited.events.filter((e) => e.method === 'SIGN').length, 1);

  const usdtLimited = fixture({ primaryBroadcastError: limited });
  const usdtId = await usdtLimited.api.sendTrc20Transfer(recipient, '2.5', key, token, 6, 'USDT', 0, (r) => { route = r; });
  const usdtBroadcasts = usdtLimited.events.filter((e) => e.method === 'wallet/broadcasttransaction');
  assert.deepEqual(usdtBroadcasts.map((e) => e.host), [primary, relay]);
  assert.deepEqual(usdtBroadcasts[0].body, usdtBroadcasts[1].body);
  assert.equal(usdtId, usdtBroadcasts[0].body.txID);
  assert.equal(route, 'fallback');
  assert.equal(usdtLimited.events.filter((e) => e.method === 'SIGN').length, 1);

  const alreadyAccepted = fixture({ primaryBroadcastError: limited, visibleOnRelay: true });
  await alreadyAccepted.api.sendTrc20Transfer(recipient, '2.5', key, token, 6);
  assert.equal(alreadyAccepted.events.filter((e) => e.method === 'wallet/broadcasttransaction').length, 1,
    'a transaction visible through the relay must not be broadcast again');

  const expired = fixture({ primaryBroadcastError: limited });
  const originalNow = Date.now;
  try {
    Date.now = () => header.expiration + 1000;
    await assert.rejects(expired.api.sendTrc20Transfer(recipient, '2.5', key, token, 6), /expired before relay/);
  } finally { Date.now = originalNow; }
  assert(!expired.events.some((e) => e.host === relay && e.method === 'wallet/broadcasttransaction'));

  const failed = fixture({ primaryError: new Error('Network Error') });
  await failed.api.sendTrxPayment(recipient, '2.5', key, undefined, 0, (r) => { route = r; });
  assert.equal(route, 'fallback');
  assert.deepEqual(failed.events.map((e) => [e.host, e.method]), [
    [primary, 'wallet/getblock'], [relay, 'wallet/getblock'], [primary, 'SIGN'],
    [relay, 'wallet/getsignweight'], [relay, 'wallet/broadcasttransaction'],
  ]);
  const tx = failed.events.at(-1).body;
  assert.equal(tx.raw_data.contract[0].parameter.value.amount, 2500000);
  assert.equal(tx.raw_data.contract[0].parameter.value.to_address, RealTronWeb.address.toHex(recipient));
  const offset = failed.events.length;
  await failed.api.sendTrxPayment(recipient, '2.5', key);
  assert.equal(failed.events[offset].host, primary, 'next operation must try primary again');

  const trc = fixture({ primaryError: Object.assign(new Error('Request failed with status code 429'), { response: { status: 429 } }) });
  await trc.api.sendTrc20Transfer(recipient, '2.5', key, token, 6, 'USDT', 0, (r) => { route = r; });
  assert.equal(route, 'fallback');
  assert.equal(trc.events.filter((e) => e.method === 'SIGN').length, 1);
  assert.equal(trc.events.at(-1).host, relay);

  for (const message of ['Insufficient balance', 'Permission denied', 'Invalid transaction', 'Request failed with status code 400', 'Request failed with status code 403']) {
    const f = fixture({ primaryError: new Error(message) });
    await assert.rejects(f.api.sendTrxPayment(recipient, '2.5', key));
    assert.equal(f.instances.length, 1);
    assert(!f.events.some((e) => e.method === 'SIGN'));
  }
  for (const status of [408, 429, 500, 502, 503, 504]) {
    assert(normal.helper.isRetryableTronBuildError(new Error(`Unable to get params: Request failed with status code ${status}`)));
  }
  const exhausted = fixture({ primaryError: new Error('Network Error'), fallbackError: new Error('Network Error') });
  await assert.rejects(exhausted.api.sendTrxPayment(recipient, '2.5', key));
  assert.equal(exhausted.events.length, 2);
  assert(!exhausted.events.some((e) => e.method === 'SIGN'));

  for (const fallback of [false, true]) {
    const f = fixture({ ...(fallback ? { primaryError: new Error('Network Error') } : {}), broadcastError: new Error('Network Error') });
    await assert.rejects(f.api.sendTrxPayment(recipient, '2.5', key));
    assert.equal(f.events.filter((e) => e.method === 'SIGN').length, 1);
    assert.equal(f.events.filter((e) => e.method === 'wallet/broadcasttransaction').length, 1);
  }
  const signedFailure = fixture({ signError: new Error('Network Error') });
  await assert.rejects(signedFailure.api.sendTrxPayment(recipient, '2.5', key));
  assert.equal(signedFailure.instances.length, 1, 'signing failure must not invoke fallback');

  const lost = fixture({ primaryError: new Error('Network Error'), broadcastError: new Error('Network Error') });
  await assert.rejects(lost.api.sendTrc20Transfer(recipient, '2.5', key, token, 6, 'USDT'), /tron_broadcast_status_unknown/);
  assert.equal(lost.events.filter((e) => e.method === 'SIGN').length, 1);
  assert.equal(lost.events.filter((e) => e.method === 'wallet/broadcasttransaction').length, 1);
  const hostile = fixture({ primaryError: new Error('Network Error'), tamper: true });
  await assert.rejects(hostile.api.sendTrc20Transfer(recipient, '2.5', key, token, 6, 'USDT'), /Invalid transaction/);
  assert(!hostile.events.some((e) => e.method === 'SIGN'));

  const isolation = fixture();
  const start = isolation.instances.length;
  await assert.rejects(isolation.helper.buildTronWithFallback(isolation.instances[0], 'https://nile.trongrid.io', async () => { throw new Error('Network Error'); }));
  assert.equal(isolation.instances.length, start);
  const rejected = fixture({ reject: true });
  await assert.rejects(rejected.api.sendTrxPayment(recipient, '1', key), /trx_broadcast_failed/);
  assert.equal(rejected.instances.length, 1);
  const mismatch = fixture({ primaryBroadcastError: limited, mismatch: true });
  await assert.rejects(mismatch.api.sendTrc20Transfer(recipient, '2.5', key, token, 6), /txid_mismatch/);
  assert.equal(mismatch.events.filter(e => e.method === 'SIGN').length, 1);
  const fromWords = fixture({ primaryError: limited });
  await fromWords.api.sendTrxPayment(recipient, '1', mnemonic);
  assert(fromWords.events.some(e => e.host === relay && e.method === 'wallet/broadcasttransaction'));
  assert(!fromWords.events.some(e => e.host === relay && e.method === 'SIGN'));
  const injected = fixture({ signError: new Error(marker) });
  await assert.rejects(injected.api.sendTrxPayment(recipient, '1', key), /^Error: transaction_sign_failed$/);
  assert.throws(() => normal.api.privateKeyFromSecret(marker + ' invalid phrase'), /^Error: private_key_derivation_failed$/);
  process.env.EXPO_PUBLIC_TRON_NETWORK = 'nile';
  const wrongNet = fixture({ primaryError: limited });
  await assert.rejects(wrongNet.api.sendTrxPayment(recipient, '1', key));
  assert.equal(wrongNet.instances.length, 1);
  process.env.EXPO_PUBLIC_TRON_NETWORK = 'mainnet';
  process.env.EXPO_PUBLIC_API_URL = 'https://example.invalid/api?key=' + marker;
  const untrusted = fixture({ primaryError: limited });
  await assert.rejects(untrusted.api.sendTrxPayment(recipient, '1', key));
  assert.equal(untrusted.instances.length, 1);
  assert.equal(leaks, 0);
  console.log('TRON fallback checks passed: local signing, relay isolation, identical rebroadcast, visibility, expiry, credential isolation.');
}

main().catch((error) => {
  const lines = String(error.stack).split('\n').filter(line => line.includes('tron-build-fallback-smoke.cjs:'));
  console.error('TRON fallback regression failed', lines.map(line => line.match(/cjs:(\d+:\d+)/)?.[1]));
  process.exitCode = 1;
});
