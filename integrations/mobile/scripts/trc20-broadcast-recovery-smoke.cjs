const assert = require('node:assert/strict');
const fs = require('node:fs');
const ts = require('typescript');
const path = require('node:path');
const hash = 'ab'.repeat(32);
const memory = new Map();
let signs = 0, broadcasts = 0, accepted = false, response;
class TronWeb {
  static isAddress() { return true; }
  static address = { fromPrivateKey: () => 'owner' };
  transactionBuilder = { triggerSmartContract: async () => ({result: {result: true}, transaction: {txID: hash, raw_data: {expiration: Date.now()+60000}}}) };
  trx = {
    getSignWeight: async () => ({current_weight:1, permission:{threshold:1}}),
    getTransaction: async () => { if (!accepted) throw Error('not found'); return {txID: hash}; },
    sendRawTransaction: async () => { broadcasts++; if (response instanceof Error) throw response; return response; },
  };
}
const storage = {getItem: async key => memory.get(key) ?? null, setItem: async (key,value) => memory.set(key,value), removeItem: async key => memory.delete(key)};
const source = fs.readFileSync(path.join(__dirname, '../src/lib/tron-transactions.ts'), 'utf8');
const compiled = ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const mod = {exports:{}};
const fallbackSource = fs.readFileSync(path.join(__dirname, '../src/lib/tron-build-fallback.ts'), 'utf8');
const fallbackCompiled = ts.transpileModule(fallbackSource,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const availability = { backendReachability: () => 'up', isBackendOffline: async () => false };
const nodes = { secondaryTronNode: () => null };
const fallbackMod = {exports:{}};
new Function('exports','require','module',fallbackCompiled)(fallbackMod.exports, name => {
  if (name === './backend-availability') return availability;
  if (name === './tron-nodes') return nodes;
  if (name === 'tronweb') return {TronWeb};
  throw Error(`Unexpected fallback dependency: ${name}`);
},fallbackMod);
new Function('exports','require','module',compiled)(mod.exports, name => {
  if (name === './backend-availability') return availability;
  if (name === './tron-nodes') return nodes;
  if (name === './tron-build-fallback') return fallbackMod.exports;
  if (name === '../wallet/native-signing') return {signNativeTron: async (tx, signer, permission) => {
    assert.deepEqual(signer, {walletId:'fixture', address:'owner', reason:'Confirm transfer'});
    assert.equal(permission,0);
    signs++;
    return {...tx,signature:['sig']};
  }};
  if (name==='tronweb') return {TronWeb};
  if (name.includes('async-storage')) return {__esModule:true,default:storage};
  if (name.includes('wallet/assets')) return {USDT_CONTRACT:'contract'};
  return {};
},mod);
const send = () => mod.exports.sendTrc20Transfer('recipient','16.3',
  {walletId:'fixture',address:'owner',reason:'Confirm transfer'},'contract',6,'USDT');
(async()=>{
  response = Error('connection lost');
  await assert.rejects(send(), /Broadcast status unknown/);
  assert.equal(signs,1); assert.equal(memory.size,1);
  accepted = true;
  assert.equal(await send(),hash);
  assert.equal(signs,1); assert.equal(broadcasts,1); assert.equal(memory.size,0);
  accepted=false; response={result:false,code:'BANDWIDTH_ERROR',message:Buffer.from('Insufficient bandwidth').toString('hex')};
  await assert.rejects(send(), /BANDWIDTH_ERROR.*Insufficient bandwidth/);
  assert.equal(memory.size,0);
  response={result:true,txid:hash};
  assert.equal(await send(),hash);
  assert.equal(memory.size,0);
  for (const [failure, expected] of [
    [Object.assign(Error('private provider response'), {response:{status:503,data:'secret'}}), /HTTP 503/],
    [Object.assign(Error('private request config'), {code:'ETIMEDOUT'}), /ETIMEDOUT/],
    [Error('Network Error'), /Network Error/],
    [Error('https://provider.invalid/secret'), /unclassified transport error/],
  ]) {
    response = failure;
    await assert.rejects(send(), error => {
      assert.match(error.message, expected);
      assert(!/secret|private|provider\.invalid/.test(error.message));
      return true;
    });
    assert.equal(memory.size,1, 'diagnostics must preserve the signed transaction');
    response={result:true,txid:hash};
    assert.equal(await send(),hash);
  }
  console.log('TRC20 rejected broadcasts preserve provider reasons; lost responses recover the same transaction without signing or sending twice.');
})().catch(e=>{console.error(e);process.exitCode=1});
