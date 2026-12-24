const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ts = require('typescript');
const { TronWeb: RealTronWeb } = require('tronweb');

const key = '1'.repeat(64); // Public test key; every network request is intercepted.
const owner = RealTronWeb.address.fromPrivateKey(key);
const recipient = RealTronWeb.address.fromPrivateKey('2'.repeat(64));
const signer = { walletId: 'fixture', address: owner, reason: 'Confirm transfer' };
const token = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';
const primary = 'https://api.trongrid.io';
const relay = 'https://api.tronoxa.com/api/v1/tron-rpc';
const header = { ref_block_bytes: '0001', ref_block_hash: '0011223344556677', timestamp: Date.now(), expiration: Date.now() + 60000 };

function fixture(options = {}) {
  const events = [], storage = new Map(), instances = [];
  class TronWeb extends RealTronWeb {
    constructor(config) {
      super(config);
      instances.push(this);
      const host = config.fullHost;
      this.trx.sign = async () => { throw new Error('Application must use native review'); };
      this.fullNode.request = async (method, body, verb) => {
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
          return { result: true, txid: body.txID };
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
    const source = fs.readFileSync(path.join(__dirname, '../src/lib', name + '.ts'), 'utf8');
    const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true } }).outputText;
    const module = { exports: {} };
    const mockedRequire = (id) => {
      if (id === '../lib/tron-build-fallback') return load('tron-build-fallback');
      if (id === './backend-availability') return {
        backendReachability: () => options.outage ? 'down' : 'up',
        isBackendOffline: async () => Boolean(options.outage),
      };
      if (id === 'tronweb') return { ...require('tronweb'), TronWeb };
      if (id === '@react-native-async-storage/async-storage') return {
        getItem: async (k) => storage.get(k) ?? null,
        setItem: async (k, v) => { storage.set(k, v); },
        removeItem: async (k) => { storage.delete(k); },
      };
      if (id === '../wallet/native-signing' || id === '../security/transaction-validation') return load(id);
      if (id === './native-runtime') return {walletRuntime: () => ({
        async reviewAndSign(walletId, kind, network, raw, reason) {
          assert.deepEqual([walletId, kind, network, reason], [signer.walletId, 'tronTransaction', 'mainnet', signer.reason]);
          events.push({ host: 'native', method: 'SIGN' });
          if (options.signError) throw options.signError;
          const txID = require('node:crypto').createHash('sha256').update(Buffer.from(raw, 'hex')).digest('hex');
          return require('tronweb').utils.crypto.signTransaction(Buffer.from(key, 'hex'), {txID}).signature[0];
        },
      })};
      if (id === '../wallet/types') return { TRON_DERIVATION_PATH: "m/44'/195'/0'/0/0" };
      if (id === '../wallet/assets') return { USDT_CONTRACT: token };
      if (id.startsWith('./')) return load(id.slice(2));
      return require(id);
    };
    const fetch = async (url) => {
      assert(url.includes('/walletsolidity/'));
      if (!options.finalized) throw Error('network down');
      const value = url.endsWith('/getnowblock')
        ? {blockID: 'ab'.repeat(32), block_header: {raw_data: {timestamp: Date.now()}}} : {};
      return {ok: true, json: async () => value};
    };
    new Function('require', 'module', 'exports', 'fetch', js)(mockedRequire, module, module.exports, fetch);
    cache.set(name, module.exports);
    return module.exports;
  }
  return { api: load('tron-transactions'), helper: load('tron-build-fallback'), events, instances, storage };
}

async function main() {
  process.env.EXPO_PUBLIC_TRON_FULL_NODE = primary;
  process.env.EXPO_PUBLIC_TRON_NETWORK = 'mainnet';
  delete process.env.EXPO_PUBLIC_API_URL;
  const paired = fixture();
  const transfer = await paired.api.previewUsdtTransfer(owner, recipient, '2.5');
  const originalPayload = transfer.payload;
  assert.ok(originalPayload.length > 0);
  assert.equal(paired.storage.size, 0);
  assert.equal(paired.events.some(e => e.method === 'SIGN' || e.method === 'wallet/broadcasttransaction'), false);
  const before = paired.events.length;
  await assert.rejects(paired.api.sendTrc20Transfer(owner, '2.5', signer, token, 6, 'USDT', 0, undefined, transfer), /E_AUTH_CANCELLED/);
  await assert.rejects(paired.api.sendTrc20Transfer(recipient, '2.6', signer, token, 6, 'USDT', 0, undefined, transfer), /E_AUTH_CANCELLED/);
  assert.equal(paired.events.length, before);
  await paired.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6, 'USDT', 0, undefined, transfer);
  assert.equal(paired.events.at(-1).body.raw_data_hex, originalPayload);
  assert.equal(paired.events.slice(before).filter(e => e.method === 'SIGN').length, 1);
  assert.equal(paired.events.slice(before).filter(e => e.method === 'wallet/triggersmartcontract').length, 0);

  const previewFixture = fixture();
  const draft = await previewFixture.api.previewTrxPayment(recipient, '2.5', owner, 0);
  assert.deepEqual(previewFixture.events.map(e => e.method), ['wallet/getblock']);
  assert.equal(previewFixture.storage.size, 0);
  const payPreview = (to, amount, permission = 0) =>
    previewFixture.api.sendTrxPayment(to, amount, signer, undefined, permission, undefined, draft);
  await assert.rejects(payPreview(owner, '2.5'), /payment_preview_mismatch/);
  await assert.rejects(payPreview(recipient, '2.6'), /payment_preview_mismatch/);
  await assert.rejects(payPreview(recipient, '2.5', 1), /payment_preview_mismatch/);
  assert.deepEqual(previewFixture.events.map(e => e.method), ['wallet/getblock']);
  await payPreview(recipient, '2.5');
  assert.deepEqual(previewFixture.events.map(e => e.method),
    ['wallet/getblock', 'SIGN', 'wallet/getsignweight', 'wallet/broadcasttransaction']);
  assert.equal(previewFixture.events.at(-1).body.txID, draft.unsigned.txID);

  const normal = fixture();
  let route;
  await normal.api.sendTrxPayment(recipient, '2.5', signer, undefined, 0, (r) => { route = r; });
  assert.equal(route, 'primary');
  assert.equal(normal.instances.length, 1);
  assert(normal.events.every((e) => e.host === (e.method === 'SIGN' ? 'native' : primary)));

  // The two incident fixes must both execute in the runtime we publish.
  const limited = Object.assign(new Error('Request failed with status code 429'), { response: { status: 429 } });
  const weightLimited = fixture({ primaryWeightError: limited });
  await weightLimited.api.sendTrxPayment(recipient, '2.5', signer);
  const weightReads = weightLimited.events.filter((e) => e.method === 'wallet/getsignweight');
  assert.deepEqual(weightReads.map((e) => e.host), [primary, relay]);
  assert.deepEqual(weightReads[0].body, weightReads[1].body, 'retry must inspect the identical transaction');
  assert.equal(weightLimited.events.filter((e) => e.method === 'SIGN').length, 1);

  const bothLimited = fixture({ primaryWeightError: limited, primaryBroadcastError: limited });
  const recoveredId = await bothLimited.api.sendTrxPayment(recipient, '2.5', signer, undefined, 0, (r) => { route = r; });
  const broadcasts = bothLimited.events.filter((e) => e.method === 'wallet/broadcasttransaction');
  assert.deepEqual(broadcasts.map((e) => e.host), [primary, relay]);
  assert.deepEqual(broadcasts[0].body, broadcasts[1].body, 'fallback must not create a second payment');
  assert.equal(recoveredId, broadcasts[0].body.txID);
  assert.equal(route, 'fallback');
  assert.equal(bothLimited.events.filter((e) => e.method === 'SIGN').length, 1);

  const usdtLimited = fixture({ primaryBroadcastError: limited });
  const usdtId = await usdtLimited.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6, 'USDT', 0, (r) => { route = r; });
  const usdtBroadcasts = usdtLimited.events.filter((e) => e.method === 'wallet/broadcasttransaction');
  assert.deepEqual(usdtBroadcasts.map((e) => e.host), [primary, relay]);
  assert.deepEqual(usdtBroadcasts[0].body, usdtBroadcasts[1].body);
  assert.equal(usdtId, usdtBroadcasts[0].body.txID);
  assert.equal(route, 'fallback');
  assert.equal(usdtLimited.events.filter((e) => e.method === 'SIGN').length, 1);
  assert.equal(usdtLimited.storage.size, 0);

  const recoveryOptions = { primaryBroadcastError: limited, broadcastError: new Error('Network Error') };
  const usdtRecovery = fixture(recoveryOptions);
  await assert.rejects(usdtRecovery.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6), /Broadcast status unknown/);
  assert.equal(usdtRecovery.storage.size, 1);
  const storedTx = JSON.parse([...usdtRecovery.storage.values()][0]);
  delete recoveryOptions.broadcastError;
  const recoveredUsdtId = await usdtRecovery.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6);
  assert.equal(recoveredUsdtId, storedTx.txID);
  assert.equal(usdtRecovery.events.filter((e) => e.method === 'SIGN').length, 1, 'saved transfer must not be signed again');
  assert.deepEqual(usdtRecovery.events.filter((e) => e.method === 'wallet/broadcasttransaction').at(-1).body, storedTx);
  assert.equal(usdtRecovery.storage.size, 0);

  const alreadyAccepted = fixture({ primaryBroadcastError: limited, visibleOnRelay: true });
  await alreadyAccepted.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6);
  assert.equal(alreadyAccepted.events.filter((e) => e.method === 'wallet/broadcasttransaction').length, 1,
    'a transaction visible through the relay must not be broadcast again');
  assert.equal(alreadyAccepted.storage.size, 0);

  const expiryOptions = { primaryBroadcastError: limited, broadcastError: new Error('Network Error') };
  const expired = fixture(expiryOptions);
  await assert.rejects(expired.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6), /Broadcast status unknown/);
  const expiredTx = JSON.parse([...expired.storage.values()][0]);
  delete expiryOptions.broadcastError;
  const originalNow = Date.now;
  const beforeRetry = expired.events.length;
  Date.now = () => expiredTx.raw_data.expiration + 1;
  try {
    await assert.rejects(expired.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6), /signed transaction expired before relay broadcast/);
  } finally { Date.now = originalNow; }
  assert(!expired.events.slice(beforeRetry).some((e) => e.host === relay && e.method === 'wallet/broadcasttransaction'));
  assert.equal(expired.events.filter((e) => e.method === 'SIGN').length, 1);
  assert.equal(expired.storage.size, 1, 'uncertain expired transaction must remain available for reconciliation');

  expiryOptions.finalized = true;
  Date.now = () => expiredTx.raw_data.expiration + 5_000;
  try {
    await assert.rejects(expired.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6), /Try again/);
    assert.equal(expired.storage.size, 0, 'two healthy post-expiry finalized indexes verify non-inclusion');
    assert.equal(expired.events.filter(e => e.method === 'SIGN').length, 1);
  } finally { Date.now = originalNow; }

  const failed = fixture({ primaryError: new Error('Network Error') });
  await failed.api.sendTrxPayment(recipient, '2.5', signer, undefined, 0, (r) => { route = r; });
  assert.equal(route, 'fallback');
  assert.deepEqual(failed.events.map((e) => [e.host, e.method]), [
    [primary, 'wallet/getblock'], [relay, 'wallet/getblock'], ['native', 'SIGN'],
    [relay, 'wallet/getsignweight'], [relay, 'wallet/broadcasttransaction'],
  ]);
  const tx = failed.events.at(-1).body;
  assert.equal(tx.raw_data.contract[0].parameter.value.amount, 2500000);
  assert.equal(tx.raw_data.contract[0].parameter.value.to_address, RealTronWeb.address.toHex(recipient));
  const offset = failed.events.length;
  await failed.api.sendTrxPayment(recipient, '2.5', signer);
  assert.equal(failed.events[offset].host, primary, 'next operation must try primary again');

  const trc = fixture({ primaryError: Object.assign(new Error('Request failed with status code 429'), { response: { status: 429 } }) });
  await trc.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6, 'USDT', 0, (r) => { route = r; });
  assert.equal(route, 'fallback');
  assert.equal(trc.events.filter((e) => e.method === 'SIGN').length, 1);
  assert.equal(trc.events.at(-1).host, relay);
  assert.equal(trc.storage.size, 0);

  for (const message of ['Insufficient balance', 'Permission denied', 'Invalid transaction', 'Request failed with status code 400', 'Request failed with status code 403']) {
    const f = fixture({ primaryError: new Error(message) });
    await assert.rejects(f.api.sendTrxPayment(recipient, '2.5', signer));
    assert.equal(f.instances.length, 1);
    assert(!f.events.some((e) => e.method === 'SIGN'));
  }
  for (const status of [408, 429, 500, 502, 503, 504]) {
    assert(normal.helper.isRetryableTronBuildError(new Error(`Unable to get params: Request failed with status code ${status}`)));
  }
  const exhausted = fixture({ primaryError: new Error('Network Error'), fallbackError: new Error('Network Error') });
  await assert.rejects(exhausted.api.sendTrxPayment(recipient, '2.5', signer));
  assert.equal(exhausted.events.length, 2);
  assert(!exhausted.events.some((e) => e.method === 'SIGN'));

  for (const fallback of [false, true]) {
    const f = fixture({ ...(fallback ? { primaryError: new Error('Network Error') } : {}), broadcastError: new Error('Network Error') });
    await assert.rejects(f.api.sendTrxPayment(recipient, '2.5', signer));
    assert.equal(f.events.filter((e) => e.method === 'SIGN').length, 1);
    assert.equal(f.events.filter((e) => e.method === 'wallet/broadcasttransaction').length, 1);
  }
  const signedFailure = fixture({ signError: new Error('Network Error') });
  await assert.rejects(signedFailure.api.sendTrxPayment(recipient, '2.5', signer));
  assert.equal(signedFailure.instances.length, 1, 'signing failure must not invoke fallback');

  const lost = fixture({ primaryError: new Error('Network Error'), broadcastError: new Error('Network Error') });
  await assert.rejects(lost.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6, 'USDT'), /Broadcast status unknown/);
  assert.equal(lost.events.filter((e) => e.method === 'SIGN').length, 1);
  assert.equal(lost.events.filter((e) => e.method === 'wallet/broadcasttransaction').length, 1);
  assert.equal(lost.storage.size, 1, 'existing signed-transaction recovery must remain intact');
  const hostile = fixture({ primaryError: new Error('Network Error'), tamper: true });
  await assert.rejects(hostile.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6, 'USDT'), /Invalid transaction/);
  assert(!hostile.events.some((e) => e.method === 'SIGN'));

  const publicNode = 'https://tron-rpc.publicnode.com';
  const outageOptions = { outage: true, primaryBroadcastError: limited, broadcastError: Error('Network Error') };
  const outage = fixture(outageOptions);
  for (const send of [
    () => outage.api.sendRegularTrx(recipient, '2.5', signer, 0),
    () => outage.api.sendTrc20Transfer(recipient, '2.5', signer, token, 6),
  ]) {
    outageOptions.outage = true;
    outageOptions.broadcastError = Error('Network Error');
    const offset = outage.events.length;
    await assert.rejects(send(), /Broadcast status unknown/);
    const sent = outage.events.slice(offset).filter(e => e.method === 'wallet/broadcasttransaction');
    assert.deepEqual(sent.map(e => e.host), [primary, publicNode]);
    assert.deepEqual(sent[0].body, sent[1].body);
    outageOptions.outage = false;
    delete outageOptions.broadcastError;
    assert.equal(await send(), sent[0].body.txID);
    assert.equal(outage.events.slice(offset).filter(e => e.method === 'SIGN').length, 1);
    assert.equal(outage.events.at(-1).host, relay);
    assert.deepEqual(outage.events.at(-1).body, sent[0].body);
    assert.equal(outage.storage.size, 0);
  }
  const outageBuild = fixture({ outage: true, primaryError: limited });
  await outageBuild.api.sendRegularTrx(recipient, '2.5', signer, 0);
  assert.equal(outageBuild.events.at(-1).host, publicNode);
  assert(!outageBuild.events.some(e => e.host === relay));

  const concurrent = fixture({ outage: true });
  const sendRegular = () => concurrent.api.sendRegularTrx(recipient, '2.5', signer, 0);
  const ids = await Promise.all([sendRegular(), sendRegular()]);
  assert.equal(ids[0], ids[1]);
  assert.equal(concurrent.events.filter(e => e.method === 'SIGN').length, 1);
  process.env.EXPO_PUBLIC_TRON_FULL_NODE = relay;
  try {
    const relayConfigured = fixture({ outage: true });
    await relayConfigured.api.sendRegularTrx(recipient, '2.5', signer, 0);
    assert(!relayConfigured.events.some(e => e.host === relay));
    assert.equal(relayConfigured.events.at(-1).host, primary);
  } finally { process.env.EXPO_PUBLIC_TRON_FULL_NODE = primary; }

  const isolation = fixture();
  const start = isolation.instances.length;
  await assert.rejects(isolation.helper.buildTronWithFallback(isolation.instances[0], 'https://nile.trongrid.io', async () => { throw new Error('Network Error'); }));
  assert.equal(isolation.instances.length, start);
  console.log('PASS: normal path, per-operation fallback, TRX/USDT integrity, error filtering, mainnet isolation, no retry after signing/broadcast, and existing recovery.');
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
