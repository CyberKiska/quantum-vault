import assert from 'node:assert/strict';
import test from 'node:test';

import {
  getBrowserObjectUrlState,
  requestBrowserDownload,
  revokeAllBrowserObjectUrls,
  revokeBrowserObjectUrl,
  scheduleBrowserObjectUrlRevocation,
} from '../../src/app/browser-download.js';
import { wipeSessionSecrets } from '../../src/app/session-wipe.js';

test('browser downloads retain bounded URLs until delayed or session cleanup', async () => {
  const originalDocument = globalThis.document;
  const originalCreateObjectURL = URL.createObjectURL;
  const originalRevokeObjectURL = URL.revokeObjectURL;
  const revoked = [];
  let nextUrl = 1;
  let clicks = 0;

  globalThis.document = {
    createElement(tagName) {
      assert.equal(tagName, 'a');
      return {
        addEventListener() {},
        click() { clicks += 1; },
        removeAttribute() {},
        remove() {},
      };
    },
  };
  URL.createObjectURL = () => `blob:test-${nextUrl++}`;
  URL.revokeObjectURL = (objectUrl) => revoked.push(objectUrl);

  try {
    const first = requestBrowserDownload(new Blob(['first']), 'first.bin');
    assert.equal(clicks, 1);
    assert.equal(getBrowserObjectUrlState().count, 1);
    scheduleBrowserObjectUrlRevocation(first, 0);
    await new Promise((resolve) => setTimeout(resolve, 5));
    assert.deepEqual(revoked, [first]);
    assert.equal(getBrowserObjectUrlState().count, 0);

    const second = requestBrowserDownload(new Blob(['second']), 'second.bin');
    assert.equal(getBrowserObjectUrlState().count, 1);
    wipeSessionSecrets();
    assert.deepEqual(revoked, [first, second]);
    assert.equal(getBrowserObjectUrlState().count, 0);

    const controller = new AbortController();
    controller.abort();
    assert.throws(
      () => requestBrowserDownload(new Blob(['blocked']), 'blocked.bin', { signal: controller.signal }),
      /cancelled/,
    );
    assert.throws(
      () => requestBrowserDownload(new Blob(['unsafe']), '../unsafe.bin'),
      /invalid/,
    );
    assert.equal(clicks, 2);

    const third = requestBrowserDownload(new Blob(['third']), 'third.bin');
    URL.revokeObjectURL = () => { throw new Error('fault injected'); };
    assert.equal(revokeBrowserObjectUrl(third), false);
    assert.equal(getBrowserObjectUrlState().count, 1);
    assert.equal(getBrowserObjectUrlState().accountingCompromised, true);
    assert.throws(
      () => requestBrowserDownload(new Blob(['blocked']), 'blocked.bin'),
      /accounting is unavailable/,
    );
    URL.revokeObjectURL = (objectUrl) => revoked.push(objectUrl);
  } finally {
    revokeAllBrowserObjectUrls();
    globalThis.document = originalDocument;
    URL.createObjectURL = originalCreateObjectURL;
    URL.revokeObjectURL = originalRevokeObjectURL;
  }
});
