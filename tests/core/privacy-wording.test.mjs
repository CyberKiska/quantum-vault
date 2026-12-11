import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repository = fileURLToPath(new URL('../../', import.meta.url));

// The contract's claim limit is that sealed padding and UUIDv4 locators do not establish anonymity or unlinkability.
// Public text may repeat or cite that limit, or speak of an anonymous pipe or descriptor, but never claim either
// property. A claim is the adjective, or the noun after a verb that asserts it, in a sentence with no negation.
// Sentences, not lines, are checked, so that a disclaimer wrapped across lines still counts.
const CLAIM = /\b(anonymous(ly)?|unlinkable)\b|\b(provides?|ensures?|guarantees?|offers?|achieves?|gives?)\b[^.]*\b(anonymity|unlinkability)\b/iu;
const PERMITTED = /anonymous (pipe|descriptor)|\b(not|no|never|nor|without|cannot)\b/iu;
test('public text never claims anonymity or unlinkability', () => {
  const files = ['README.md', 'USAGE.md', 'ARCHITECTURE.md'].filter((file) => fs.existsSync(path.join(repository, file)));
  for (const directory of ['docs', 'src', 'scripts']) {
    for (const file of fs.readdirSync(path.join(repository, directory), { recursive: true })) {
      const relative = path.join(directory, file);
      if (!relative.startsWith(path.join('docs', 'internal')) && /\.(md|mjs|js|json|txt)$/u.test(relative)) files.push(relative);
    }
  }
  const claims = [];
  for (const file of files) {
    const sentences = fs.readFileSync(path.join(repository, file), 'utf8').replace(/\s+/gu, ' ').split(/(?<=[.!?;])\s/u);
    for (const sentence of sentences) {
      if (CLAIM.test(sentence) && !PERMITTED.test(sentence)) claims.push(`${file}: ${sentence}`);
    }
  }
  assert.ok(files.length > 100, 'the scan reached the public tree');
  assert.deepEqual(claims, []);
});
