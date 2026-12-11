import fs from 'node:fs';
import { Socket } from 'node:net';
import { ReadStream } from 'node:tty';
import { admittedV3RecipientKeyMaximum, assertExploratoryV3BackupSecret } from './v3-pkcs8-backup.js';

// The launcher determines whether the caller supplied descriptor 3 before Node opens its own descriptors.
export async function readV3BackupSecrets(count, { terminal, signal, adapter, admission }) {
  if (!Number.isInteger(count) || count < 1 || count > admittedV3RecipientKeyMaximum(admission)) throw new Error('invalid secret count');
  signal.throwIfAborted();
  const bytes = Buffer.alloc(65 * count);
  const secrets = [];
  let stream, terminalFd, timer, abortRead;
  let previousEcho, used = 0;
  try {
    if (terminal) {
      terminalFd = fs.openSync('/dev/tty', fs.constants.O_RDWR | fs.constants.O_NOCTTY);
      stream = new ReadStream(terminalFd);
      previousEcho = adapter.exchangeTerminalEcho(terminalFd, 0);
      fs.writeSync(terminalFd, `Enter ${count} backup secret(s), one per line (input hidden):\n`);
    } else {
      adapter.assertSecretPipe(3);
      stream = new Socket({ fd: 3, readable: true, writable: false });
    }
    await new Promise((resolve, reject) => {
      const failed = () => reject(new Error('secret input failed'));
      abortRead = failed;
      timer = setTimeout(failed, 30_000);
      const data = (chunk) => {
        try {
          for (const ch of chunk) {
            if (used >= bytes.length || (used % 65 === 64 ? ch !== 10
              : !((ch >= 48 && ch <= 57) || (ch >= 97 && ch <= 102)))) throw new Error('invalid secret record');
            bytes[used++] = ch;
          }
          if (terminal && used === bytes.length) resolve();
        } catch { failed(); } finally { chunk.fill(0); }
      };
      const ended = () => used === bytes.length ? resolve() : failed();
      stream.on('data', data);
      stream.once('end', ended);
      stream.once('error', failed);
      signal.addEventListener('abort', failed, { once: true });
      stream.once('close', failed);
    });
    for (let offset = 0; offset < bytes.length; offset += 65) {
      if (bytes[offset + 64] !== 10) throw new Error('missing line ending');
      const secret = Uint8Array.from(bytes.subarray(offset, offset + 64));
      secrets.push(secret);
      assertExploratoryV3BackupSecret(secret);
    }
    return secrets;
  } catch (error) {
    for (const secret of secrets) secret.fill(0);
    throw error;
  } finally {
    clearTimeout(timer);
    if (abortRead) signal.removeEventListener('abort', abortRead);
    bytes.fill(0);
    try {
      if (previousEcho !== undefined) adapter.exchangeTerminalEcho(terminalFd, previousEcho);
    } catch (error) {
      for (const secret of secrets) secret.fill(0);
      throw error;
    } finally {
      if (stream) stream.destroy();
      else if (terminalFd !== undefined) fs.closeSync(terminalFd);
    }
  }
}
