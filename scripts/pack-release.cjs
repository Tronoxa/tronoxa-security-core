// Stage the distribution separately so npm can validate the original dependency
// graph (including root overrides) before it classifies dependencies as bundled.
const { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { execFileSync } = require('node:child_process');
const { tmpdir } = require('node:os');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const manifest = require('../package.json');
const lock = require('../package-lock.json').packages;

function pack(destination) {
  const stage = mkdtempSync(path.join(tmpdir(), 'tronoxa-dist-'));
  try {
    for (const entry of manifest.files) {
      cpSync(path.join(root, entry), path.join(stage, entry), {recursive:true});
    }
    for (const [entry, meta] of Object.entries(lock)) {
      if (!entry || meta.dev) continue;
      if (!entry.startsWith('node_modules/') || entry.includes('..')) throw Error('Unexpected lock path');
      const src = path.join(root, entry);
      const installed = JSON.parse(readFileSync(path.join(src, 'package.json'), 'utf8'));
      if (installed.version !== meta.version) throw Error('Unexpected dependency ' + entry);
      const dest = path.join(stage, entry);
      mkdirSync(path.dirname(dest), {recursive:true});
      cpSync(src, dest, {recursive:true, filter: file => path.basename(file) !== 'node_modules'});
    }
    const dist = {...manifest, bundleDependencies: ['tronweb']};
    delete dist.scripts;
    delete dist.devDependencies;
    writeFileSync(path.join(stage, 'package.json'), JSON.stringify(dist, null, 2) + '\n');
    mkdirSync(destination, {recursive:true});
    return execFileSync(process.execPath, [process.env.npm_execpath, 'pack', '--silent',
      '--ignore-scripts', '--pack-destination', destination], {cwd:stage, encoding:'utf8'}).trim();
  } finally {
    rmSync(stage, {recursive:true, force:true});
  }
}
module.exports = pack;
if (require.main === module) console.log(pack(path.join(root, 'artifacts')));
