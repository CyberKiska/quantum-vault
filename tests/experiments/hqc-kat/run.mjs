import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const sets = new Map([
  ['HQC-1', [1, 1361599, 'c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e']],
  ['HQC-3', [3, 2725199, '7dcb2b670d1e108c0d7dc0c88b466c63c121de5ac4f96fd2e868c7040065a4ff']],
  ['HQC-5', [5, 4358399, 'e5066df4ec3dbe012d60a4a66ce5e0c2f1996d11af8a8eb66333f15b51095edb']],
]);

const [source, set] = process.argv.slice(2);
if (process.argv.length !== 4 || !sets.has(set)) throw Error('supply the webpqc checkout and an exact HQC parameter set');
if (process.versions.node !== '26.14.0' || process.versions.openssl !== '3.5.9') throw Error('unexpected runtime tuple');
const [level, size, hash] = sets.get(set);
const directory = resolve(source, 'packages/hqc');
const fixture = await open(resolve(directory, 'test/vectors/kat', set.toLowerCase(), 'PQCkemKAT_32.rsp'), 'r');
const bytes = Buffer.alloc(size);
try {
  const stat = await fixture.stat();
  if (!stat.isFile() || stat.size !== size) throw Error('unexpected HQC fixture length');
  for (let offset = 0; offset < size;) {
    const { bytesRead } = await fixture.read(bytes, offset, size - offset);
    if (bytesRead === 0) throw Error('truncated HQC fixture');
    offset += bytesRead;
  }
} finally {
  await fixture.close();
}
if (createHash('sha256').update(bytes).digest('hex') !== hash) throw Error('unexpected HQC fixture digest');

const load = path => import(pathToFileURL(resolve(directory, path)));
const implementation = await load('src/hqc' + level + '.ts');
const { withRandom, NistDrbg } = await load('test/drng.ts');
const { parseKAT } = await load('test/utils.ts');
const { seed, sk, pk, ct, ss } = parseKAT(bytes.toString('ascii'));
const generate = implementation['generateHqc' + level + 'KeyPair'];
const encapsulator = implementation['createHqc' + level + 'Encapsulator'];
const decapsulator = implementation['createHqc' + level + 'Decapsulator'];
const pure = { useWebCrypto: false };
const equal = (a, b) => Buffer.from(a).equals(b);
if (![seed, sk, pk, ct, ss].every(column => column.length === 100)) throw Error('unexpected vector count');

for (let i = 0; i < seed.length; i++) {
  const random = new NistDrbg(seed[i]);
  await withRandom(out => random.fill(out), async () => {
    const [publicKey, secretKey] = await generate();
    if (!equal(pk[i], publicKey) || !equal(sk[i], secretKey)) throw Error('key generation mismatch at ' + i);
    const [ciphertext, shared] = await (await encapsulator(publicKey, pure)).encap();
    if (!equal(ct[i], ciphertext) || !equal(ss[i], shared)) throw Error('encapsulation mismatch at ' + i);
  });
  const opener = await decapsulator(sk[i], pure);
  try {
    if (!equal(ss[i], await opener.decap(ct[i]))) throw Error('decapsulation mismatch at ' + i);
    const changed = Uint8Array.from(ct[i]);
    changed[0] ^= 1;
    const rejected = await opener.decap(changed);
    if (equal(ss[i], rejected) || !equal(rejected, await opener.decap(changed))) throw Error('implicit rejection mismatch at ' + i);
  } finally {
    opener.destroy();
  }
}
console.log(set + ' v5.1: 100 KATs and 100 implicit-rejection controls passed');
