import { constants as fsConstants } from 'node:fs';
import { open, unlink } from 'node:fs/promises';
import { resolve } from 'node:path';
import { buildV3PrivateReviewBundle } from './build-v3-private-review-bundle.mjs';
import {
  createV3PrivateReviewPacket,
  loadV3PrivateReviewPacketFile,
  summarizeV3PrivateReviewPacket,
} from './lib/v3-private-review-packet.mjs';

function parseArguments(args) {
  if (args.length === 0) return { mode: 'summarize' };
  const values = new Map();
  for (let index = 0; index < args.length; index += 2) {
    const option = args[index];
    const value = args[index + 1];
    if (!['--expected-packet-sha3-512', '--output', '--verify'].includes(option)) {
      throw new Error(`unknown argument ${option}`);
    }
    if (typeof value !== 'string' || value.length === 0 || value.startsWith('--')) {
      throw new Error(`${option} requires one value`);
    }
    if (values.has(option)) throw new Error(`duplicate argument ${option}`);
    values.set(option, value);
  }
  if (values.has('--output')) {
    if (values.size !== 1) throw new Error('--output cannot be combined with another option');
    return { mode: 'write', path: values.get('--output') };
  }
  if (values.has('--verify') && values.has('--expected-packet-sha3-512') && values.size === 2) {
    return {
      expectedPacketDigestValue: values.get('--expected-packet-sha3-512'),
      mode: 'verify',
      path: values.get('--verify'),
    };
  }
  throw new Error('verification requires --verify <packet> and --expected-packet-sha3-512 <128-lowercase-hex>');
}

async function writeNewPrivatePacket(path, bytes) {
  if (!Number.isInteger(fsConstants.O_NOFOLLOW)) throw new Error('private review packet creation requires O_NOFOLLOW support');
  const resolvedPath = resolve(path);
  let created = false;
  try {
    const handle = await open(
      resolvedPath,
      fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | fsConstants.O_NOFOLLOW,
      0o600,
    );
    created = true;
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch (error) {
    if (created) await unlink(resolvedPath).catch(() => {});
    throw error;
  }
}

async function main() {
  const command = parseArguments(process.argv.slice(2));
  if (command.mode === 'verify') {
    const verified = await loadV3PrivateReviewPacketFile({
      expectedPacketDigestValue: command.expectedPacketDigestValue,
      packetPath: command.path,
    });
    console.log(JSON.stringify(summarizeV3PrivateReviewPacket(verified, { status: 'whole-packet-identity-verified' }), null, 2));
    return;
  }
  const bundle = await buildV3PrivateReviewBundle({ includeFileBytes: true });
  const packet = createV3PrivateReviewPacket(bundle);
  if (command.mode === 'write') await writeNewPrivatePacket(command.path, packet.bytes);
  console.log(JSON.stringify(summarizeV3PrivateReviewPacket(packet), null, 2));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    // This command is safe for aggregate logs by default. Parser diagnostics
    // may contain private manifest paths, so they are intentionally not echoed.
    void error;
    console.error('V3 private review packet: FAIL');
    process.exit(1);
  });
}
