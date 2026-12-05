import { spawn } from 'node:child_process';
import path from 'node:path';

// Runs one reader command in a fresh process with an empty home. `secret` is written to fd 3 followed by one LF;
// several secrets are passed joined by LF, in the order of the keys. `coldPolicy` denies the network and the
// creating machine's files for a command run with `cold: true`.
export function createReaderCli({ reader, cwd, home, coldPolicy }) {
  return async function cli(command, config, { cold = false, secret = Buffer.alloc(0), binarySecret = false, entry } = {}) {
    const args = [...(Array.isArray(command) ? command : [command]), config];
    let exe = path.join(reader, entry ? 'node' : 'qv'), argv = entry ? [entry, ...args] : args;
    if (cold) { argv = ['-p', coldPolicy, exe, ...argv]; exe = '/usr/bin/sandbox-exec'; }
    const child = spawn(exe, argv, { cwd, env: { HOME: home, PATH: '/usr/bin:/bin', OPENSSL_CONF: '/dev/null' },
      stdio: ['ignore', 'pipe', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout.on('data', (b) => { stdout += b; }); child.stderr.on('data', (b) => { stderr += b; });
    child.stdio[3].on('error', () => {}); child.stdio[3].end(binarySecret ? secret : Buffer.concat([Buffer.from(secret), Buffer.from('\n')]));
    const [code, terminationSignal] = await new Promise((resolve, reject) => { child.on('error', reject); child.on('close', (...status) => resolve(status)); });
    return { code, terminationSignal, stderr, result: stdout.trim() ? JSON.parse(stdout.trim()) : null };
  };
}
