import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { loadExploratoryV3PosixAdapter } from '../../src/core/cli/lib/v3-node-file-transaction.js';
import { captureV3KitCreationSource, captureV3KitCreationSources, openV3CreatorSourceFile } from '../../src/core/cli/lib/v3-node-creator-source.js';

if (process.env.QV_M3_QUALIFY !== '1') {
  test('source snapshots require the packaged POSIX adapter', { skip: 'set QV_M3_QUALIFY=1' }, () => {});
} else {
  const native = process.env.QV_M3_NATIVE ?? path.join(process.env.QV_M3_READER, 'v3-posix.node');
  const adapter = loadExploratoryV3PosixAdapter(native);

  function fixture(t, bytes) {
    const dir = fs.mkdtempSync('/private/tmp/qv-creator-source-');
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const filePath = path.join(dir, 'source');
    fs.writeFileSync(filePath, bytes);
    return { filePath, dir };
  }

  test('multi-entry holds distinct regular sources under one byte cap and wipes them on any source change', async t => {
    const { filePath, dir } = fixture(t, Buffer.from('first'));
    const second = path.join(dir, 'second');
    fs.writeFileSync(second, 'second');
    const sources = [{ source: second, logicalName: 'z.bin', mediaType: null },
      { source: filePath, logicalName: 'a.bin', mediaType: null }];
    const pending = await captureV3KitCreationSources({ adapter, sources });
    assert.equal(Buffer.from(pending.bytes).toString(), 'firstsecond');
    assert.deepEqual(pending.entryLayout.map(e => e.logicalName), ['a.bin', 'z.bin']);
    fs.writeFileSync(second, 'changed');
    await assert.rejects(pending.revalidate());
    assert.ok(pending.bytes.every(b => b === 0));
    pending.close();

    fs.truncateSync(second, 2_000_000);
    await assert.rejects(captureV3KitCreationSources({ adapter, sources }), /exceeds bound/u);
    for (const alias of ['hard', 'symbolic']) {
      const other = path.join(dir, alias);
      if (alias === 'hard') fs.linkSync(filePath, other);
      else fs.symlinkSync(filePath, other);
      await assert.rejects(captureV3KitCreationSources({ adapter,
        sources: [{ ...sources[0], source: other }, sources[1]] }));
    }
  });

  test('empty and multiblock files revalidate; reads and retained buffers have bounded lifetimes', async t => {
    for (const length of [0, 131073]) {
      const bytes = Buffer.alloc(length, 0x6b);
      const { filePath } = fixture(t, bytes);
      const file = openV3CreatorSourceFile({ adapter, filePath, maximum: length });
      try {
        let bytesRead = 0, last;
        const digest = await file.scan((chunk, offset) => {
          assert.equal(offset, bytesRead);
          assert.ok(chunk.length > 0 && chunk.length <= 65536);
          assert.ok(Buffer.from(chunk).equals(bytes.subarray(offset, offset + chunk.length)));
          bytesRead += chunk.length;
          last = chunk;
        });
        assert.equal(bytesRead, length);
        assert.ok(!last || last.every(value => value === 0));
        assert.equal(digest, createHash('sha3-512').update(bytes).digest('hex'));
        assert.equal(await file.scan(), digest);
      } finally { file.close(); }
      await assert.rejects(file.scan());
      const snapshot = await captureV3KitCreationSource({ adapter, filePath });
      try {
        assert.deepEqual(Buffer.from(snapshot.bytes), bytes);
        await snapshot.revalidate();
        assert.ok(snapshot.bytes.every(value => value === 0));
        await assert.rejects(snapshot.revalidate());
      } finally { snapshot.close(); }
    }
  });

  test('an unlinked, exchanged, truncated or rewritten input fails before publication', async t => {
    for (const mutate of [
      p => fs.unlinkSync(p),
      p => { fs.renameSync(p, p + '.old'); fs.copyFileSync(p + '.old', p); },
      p => fs.truncateSync(p, 1),
      p => fs.writeFileSync(p, Buffer.alloc(65537, 0xaa)),
      p => { const dir = path.dirname(p); fs.renameSync(dir, dir + '.old'); fs.mkdirSync(dir);
        try { fs.linkSync(path.join(dir + '.old', 'source'), p); } finally { t.after(() => fs.rmSync(dir + '.old', { recursive: true })); } },
    ]) {
      const { filePath } = fixture(t, Buffer.alloc(65537, 0x55));
      const snapshot = await captureV3KitCreationSource({ adapter, filePath });
      try {
        mutate(filePath);
        await assert.rejects(snapshot.revalidate());
        assert.ok(snapshot.bytes.every(value => value === 0));
      } finally { snapshot.close(); }
    }
  });

  test('oversize, links, directories, mid-scan cancellation and close refuse safely', async t => {
    const { filePath, dir } = fixture(t, Buffer.alloc(2_000_001, 0x34));
    await assert.rejects(captureV3KitCreationSource({ adapter, filePath }), /exceeds bound/u);
    const link = path.join(dir, 'link');
    fs.symlinkSync(filePath, link);
    for (const p of [dir, link]) await assert.rejects(captureV3KitCreationSource({ adapter, filePath: p }));
    for (const cancel of [true, false]) {
      const controller = new AbortController();
      const file = openV3CreatorSourceFile({ adapter, filePath, maximum: 2_000_001, signal: controller.signal });
      let calls = 0;
      try {
        await assert.rejects(file.scan(() => {
          calls++;
          if (cancel) controller.abort();
          else file.close();
        }));
        assert.equal(calls, 1);
      } finally { file.close(); }
    }
  });
}
