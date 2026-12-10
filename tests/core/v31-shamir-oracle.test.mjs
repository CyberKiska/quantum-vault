import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { disposeExploratoryV3Qvsh, withExploratoryV3ReconstructedSecret, writeExploratoryV3QvshSet } from '../../src/core/crypto/v3/m2/qvsh.js';

const vectors = JSON.parse(readFileSync(new URL('../fixtures/recovery-math/shamir.json', import.meta.url)));
const exhaustive = process.env.QV_FV_EXHAUSTIVE === '1';

test('QVSH frames and reconstructed secrets agree with the independent polynomial oracle', async () => {
  let checked = 0;
  for (const vector of vectors) {
    const { threshold } = vector;
    const secret = Buffer.from(vector.secret, 'hex');
    const shares = await writeExploratoryV3QvshSet({ secret, threshold, shareCount: 16,
      randomBytes: () => Buffer.from(vector.coefficients, 'hex') });
    try {
      const frames = shares.map((share) => share.bytes);
      assert.equal(createHash('sha3-512').update(Buffer.concat(frames)).digest('hex'), vector.framesSha3_512);
      for (let n = threshold + 1; n <= 16; n++) {
        const first = (1 << threshold) - 1, last = first << (n - threshold);
        for (let mask = first; mask <= last; mask++) {
          if (!exhaustive && mask !== first && mask !== last) continue;
          const basis = frames.slice(0, n).filter((_, i) => mask & (1 << i));
          if (basis.length !== threshold) continue;
          withExploratoryV3ReconstructedSecret({ authenticatedShares: basis, shareCount: n, threshold,
            consume: (value) => assert.deepEqual(Buffer.from(value), secret) });
          checked++;
        }
      }
      const changed = frames.slice(0, threshold + 1);
      changed[threshold] = Uint8Array.from(changed[threshold]);
      changed[threshold][9] ^= 1;
      assert.throws(() => withExploratoryV3ReconstructedSecret({ authenticatedShares: changed, shareCount: 16,
        threshold, consume: () => assert.fail('accepted inconsistent extra share') }), { code: 'fixity-failed' });
    } finally {
      for (const share of shares) disposeExploratoryV3Qvsh({ share });
    }
  }
  assert.equal(checked, exhaustive ? 130903 : 210);
});
