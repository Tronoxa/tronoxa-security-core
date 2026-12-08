// Run with npm run test:package after building from a clean npm ci.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { mkdtempSync, writeFileSync, rmSync, readFileSync } = require('node:fs');
const { createRequire } = require('node:module');
const { tmpdir } = require('node:os');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const manifest = require('../package.json');
const lock = require('../package-lock.json').packages;
const temp = mkdtempSync(path.join(tmpdir(), 'tronoxa-package-'));
function npm(cwd, args) {
  return execFileSync(process.execPath, [process.env.npm_execpath, ...args], {
    cwd, encoding: 'utf8', env: { ...process.env, NODE_PATH: '' },
  });
}

try {
  const name = npm(root, ['pack', '--silent', '--ignore-scripts', '--pack-destination', temp]).trim();
  assert.equal(name, 'tronoxa-security-core-' + manifest.version + '.tgz');
  writeFileSync(path.join(temp, 'package.json'), JSON.stringify({name:'consumer-check', private:true}));
  npm(temp, ['install', '--ignore-scripts', '--no-fund', '--no-audit', '--prefer-offline', './' + name]);
  const app = createRequire(path.join(temp, 'package.json'));
  const core = createRequire(app.resolve(manifest.name));
  const tron = createRequire(core.resolve('tronweb'));
  const ethers = createRequire(tron.resolve('ethers'));
  for (const [dep, resolver] of [['ws', ethers], ['axios', tron]]) {
    const file = resolver.resolve(dep + '/package.json');
    assert.ok(file.startsWith(path.join(temp, 'node_modules') + path.sep));
    const { version } = JSON.parse(readFileSync(file, 'utf8'));
    assert.equal(version, lock['node_modules/' + dep].version, dep + ' differs from the reviewed lock');
    console.log('External consumer resolved ' + dep + '@' + version);
  }
  app(manifest.name);
} finally {
  rmSync(temp, { recursive: true, force: true });
}
