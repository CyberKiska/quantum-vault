import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  BINARY_CORPUS_FAMILIES,
  MANIFEST_CORPUS_FAMILIES,
  verifyCorpusFamilyRegistry,
} from '../../scripts/lib/corpus-families.mjs';

test('corpus family discovery fails closed on an unregistered directory', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'qv-corpus-families-'));
  try {
    for (const family of [...BINARY_CORPUS_FAMILIES, ...MANIFEST_CORPUS_FAMILIES, 'future-unregistered']) {
      await mkdir(join(directory, family));
    }
    await assert.rejects(
      () => verifyCorpusFamilyRegistry(directory),
      /corpus family registry mismatch/,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
