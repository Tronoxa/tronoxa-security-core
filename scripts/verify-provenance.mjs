import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import path from 'node:path';

async function walk(dir, ignoreMaps) {
  const files = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const file = path.posix.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...await walk(file, ignoreMaps));
    else if (!entry.isFile()) throw Error('Unexpected file type at ' + file);
    else if (!ignoreMaps || !file.endsWith('.map')) files.push(file);
  }
  return files;
}

async function verify(scope, directories) {
  const manifest = await readFile('provenance/' + scope + '-files.sha256', 'utf8');
  const files = (await Promise.all(directories.map(dir => walk(dir, scope === 'bsc')))).flat().sort();
  if (!files.length) throw Error('No files found for ' + scope);
  const lines = [];
  for (const file of files) {
    const hash = createHash('sha256').update(await readFile(file)).digest('hex');
    lines.push(hash + '  ' + file);
  }
  if (lines.join('\n') + '\n' !== manifest) throw Error('File set or checksum mismatch for ' + scope);
  console.log('Verified ' + files.length + ' ' + scope + ' provenance files.');
}

await verify('bsc', ['packages/bsc-core', 'integrations/mobile-bsc']);
await verify('mobile', ['integrations/mobile']);
