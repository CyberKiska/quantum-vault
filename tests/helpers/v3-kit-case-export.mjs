// Run by hand, never as a test: writes the shared V3 kit cases that both readers must handle identically.
//
//   QV_M3_READER=<freshly built reader> node tests/helpers/v3-kit-case-export.mjs <absolute, empty output directory>
//
// The kits are created through the reader's own commands (provision-key, create, create-custodian,
// create-transparent). Every secret is the public synthetic value, so all files are public test data.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalizeJsonToBytes as canonical } from '../../src/core/crypto/manifest/jcs.js';
import { createReaderCli } from './v3-m3-reader-cli.mjs';

const output = process.argv[2];
const reader = process.env.QV_M3_READER;
if (process.argv.length !== 3 || !path.isAbsolute(output ?? '') || !reader) {
  throw new Error('usage: QV_M3_READER=<reader> node tests/helpers/v3-kit-case-export.mjs <absolute output directory>');
}
fs.mkdirSync(output, { recursive: true });
if (fs.readdirSync(output).length !== 0) throw new Error('the output directory must be empty');

const SECRET = '0123456789abcdef'.repeat(4);
const FLIP_OFFSET = 2000;
const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const commit = execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: repository, encoding: 'utf8' }).trim();
const root = fs.mkdtempSync('/private/tmp/qv-kit-case-export-');
process.on('exit', () => fs.rmSync(root, { recursive: true, force: true }));
const home = path.join(root, 'home'); fs.mkdirSync(home, { mode: 0o700 });
const cli = createReaderCli({ reader, cwd: root, home, coldPolicy: '' });
const secret = Buffer.from(SECRET);
const entry = Buffer.alloc(4096, 0x5a);
let serial = 0;
const privateDirectory = (...parts) => { const p = path.join(root, ...parts); fs.mkdirSync(p, { recursive: true, mode: 0o700 }); return p; };
const config = (value) => { const p = path.join(root, `config-${(serial += 1)}.json`); fs.writeFileSync(p, canonical(value)); return p; };
const succeeded = (name, run, key) => {
  if (run.code !== 0 || run.result?.[key] !== true) throw new Error(`${name} failed: ${JSON.stringify(run.result)}`);
  return run.result;
};
const copy = (from, to) => { fs.mkdirSync(path.dirname(to), { recursive: true }); fs.copyFileSync(from, to); };

async function provision(name) {
  const backup = path.join(privateDirectory('keys', name), 'key.p8');
  succeeded('provision-key', await cli('provision-key', config({ keyBackupOutput: backup }), { secret }), 'keyProvisioned');
  return { backup, ref: `${backup}.public-ref.json`, publicKey: `${backup}.public-key.der`,
    digest: JSON.parse(fs.readFileSync(`${backup}.public-ref.json`, 'utf8')).digestValue };
}

function kitLayout(name, extra = []) {
  const directories = Object.fromEntries(['capsules', 'pin-a', 'pin-b', ...extra].map((d) => [d, privateDirectory(name, d)]));
  return { ...directories, pins: [path.join(directories['pin-a'], 'intent.json'), path.join(directories['pin-b'], 'intent.json')] };
}

// The two pin copies of a kit are the same file; one is delivered.
function deliverPin(kit, to) {
  const [a, b] = kit.pins.map((p) => fs.readFileSync(p));
  if (!a.equals(b)) throw new Error('the pin copies differ');
  copy(kit.pins[0], to);
}

const source = path.join(privateDirectory('creator'), 'entry.bin');
fs.writeFileSync(source, entry);
const capsulesOf = (result) => result.outputs.filter((o) => o.kind === 'capsule');

// Owner-key kit: one key opens every capsule.
{
  const key = await provision('owner');
  const kit = kitLayout('owner', ['key']);
  const result = succeeded('create', await cli('create', config({ acknowledgeIndependentRetention: true,
    capsuleDirectory: kit.capsules, keyBackup: key.backup, keyBackupOutput: path.join(kit.key, 'key.p8'), keyRef: key.ref,
    pinOutputs: kit.pins, source }), { secret }), 'kitComplete');
  capsulesOf(result).forEach((o, index) => copy(o.outputPath, path.join(output, 'owner', `capsule-${index + 1}.qvcs`)));
  copy(path.join(kit.key, 'key.p8'), path.join(output, 'owner', 'key.p8'));
  copy(path.join(kit.key, 'key.p8.public-ref.json'), path.join(output, 'owner', 'key.p8.public-ref.json'));
  deliverPin(kit, path.join(output, 'owner', 'pin.json'));
  const flipped = fs.readFileSync(path.join(output, 'owner', 'capsule-3.qvcs'));
  flipped[FLIP_OFFSET] ^= 1;
  fs.writeFileSync(path.join(output, 'owner', 'capsule-3-flipped.qvcs'), flipped);
}

// Custodian kit: capsule N is sealed to key N alone.
{
  const keys = [await provision('custodian-1'), await provision('custodian-2'), await provision('custodian-3')];
  const kit = kitLayout('custodian');
  const result = succeeded('create-custodian', await cli('create-custodian', config({ acknowledgeIndependentRetention: true,
    capsuleDirectory: kit.capsules, pinOutputs: kit.pins, publicKeys: keys.map((k) => k.publicKey), source })), 'kitDelivered');
  capsulesOf(result).forEach((o, index) => {
    if (o.custodianKeyRef !== keys[index].digest) throw new Error('capsule order differs from key order');
    copy(o.outputPath, path.join(output, 'custodian', `capsule-${index + 1}.qvcs`));
    copy(keys[index].backup, path.join(output, 'custodian', `key-${index + 1}.p8`));
    copy(keys[index].ref, path.join(output, 'custodian', `key-${index + 1}.p8.public-ref.json`));
  });
  deliverPin(kit, path.join(output, 'custodian', 'pin.json'));
}

// Transparent kit: no key; any two capsules recover.
{
  const kit = kitLayout('transparent');
  const result = succeeded('create-transparent', await cli('create-transparent', config({ acknowledgeIndependentRetention: true,
    capsuleDirectory: kit.capsules, pinOutputs: kit.pins, source })), 'kitComplete');
  capsulesOf(result).forEach((o, index) => copy(o.outputPath, path.join(output, 'transparent', `capsule-${index + 1}.qvct`)));
  deliverPin(kit, path.join(output, 'transparent', 'pin.json'));
}

fs.writeFileSync(path.join(output, 'entry.bin'), entry);
fs.writeFileSync(path.join(output, 'README.md'), `# Shared kit cases (test data)

Public synthetic test data for the kit-level behaviour that the JavaScript reader and the Rust
\`qvault-cli v3 restore|verify\` must show identically. No file is a real secret: every key backup
opens with the public synthetic secret \`${SECRET}\`.

Created by \`tests/helpers/v3-kit-case-export.mjs\` of the Quantum Vault JavaScript repository
(base commit \`${commit}\`; the script is committed together with the JavaScript test that runs
these files), through the reader's own commands. Keys, salts and encapsulation randomness are fresh
on every run, so a rerun produces different bytes with the same structure.

| Path | Content |
| --- | --- |
| \`entry.bin\` | the 4,096-byte entry (\`0x5a\` repeated) that every recovery must output |
| \`owner/capsule-{1,2,3}.qvcs\`, \`owner/key.p8\`, \`owner/key.p8.public-ref.json\`, \`owner/pin.json\` | owner-key kit: one key opens all three capsules |
| \`owner/capsule-3-flipped.qvcs\` | capsule 3 with one bit flipped at byte ${FLIP_OFFSET} |
| \`custodian/capsule-{1,2,3}.qvcs\`, \`custodian/key-{1,2,3}.p8\`, \`custodian/key-{1,2,3}.p8.public-ref.json\`, \`custodian/pin.json\` | custodian kit: capsule N is sealed to key N alone |
| \`transparent/capsule-{1,2,3}.qvct\`, \`transparent/pin.json\` | transparent kit: no key |

Expected results (from the contract, never from running either reader): any two capsules of a kit
recover \`entry.bin\`; capsules 1, 2 and 3-flipped of the owner kit report
\`opened, opened, locked-or-corrupt\`; a byte-identical copy of a capsule is \`duplicate\`;
custodian capsules 1 and 2 recover with keys 1 and 2, and capsule 1 alone with key 1 is \`opened\`
but not recoverable; a pin of another kit is \`unanchored\` for every case.
`);
console.log(JSON.stringify({ output, commit, files: fs.readdirSync(output, { recursive: true }).sort() }));
