import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test } from '@playwright/test';
import { getBrowserFixtureSet } from './fixture-factory.mjs';
import { buildQsigFixture } from '../../../src/core/crypto/selftest.js';
import {
  decryptFile,
  hashBytes,
  parseLifecycleShard,
  restoreFromShards,
  zeroizeParsedLifecycleShard,
} from '../../../src/app/crypto-service.js';
import { wipeRestoreResult } from '../../../src/core/crypto/zeroize.js';
import { lastToast, openArchiveReviewHub, openProMode, openProTab, evaluateAndReleaseRestore } from './ui-helpers.mjs';
import { expectNoHorizontalOverflow } from './visual-assertions.mjs';

export {
  assert,
  buildQsigFixture,
  decryptFile,
  evaluateAndReleaseRestore,
  expect,
  expectNoHorizontalOverflow,
  getBrowserFixtureSet,
  hashBytes,
  lastToast,
  openArchiveReviewHub,
  openProMode,
  openProTab,
  parseLifecycleShard,
  restoreFromShards,
  test,
  wipeRestoreResult,
  zeroizeParsedLifecycleShard,
};

export const REPO_ROOT = fileURLToPath(new URL('../../..', import.meta.url));
export const ARCHIVE_EXTERNAL_COPY_HAZARD = 'One or more archive downloads were requested and may remain outside page control; retain them under the archive custody policy or securely delete them. A threshold set is a complete recovery root.';
export const PRIVATE_KEY_EXTERNAL_COPY_HAZARD = 'A raw private-key download was requested and may remain outside page control; the browser cannot delete it. Securely delete every unneeded copy under the key-custody policy.';
export const RESTORE_PLAINTEXT_EXTERNAL_COPY_HAZARD = 'A restored plaintext download was requested and may remain outside page control; cancellation, page cleanup, and object-URL revocation cannot delete a browser-managed copy.';

export function mimeTypeForFilename(name) {
  if (/\.json$/i.test(name)) return 'application/json';
  return 'application/octet-stream';
}

export async function payloadFromDownload(download, overrideName = '') {
  const path = await download.path();
  const name = overrideName || download.suggestedFilename();
  return {
    name,
    mimeType: mimeTypeForFilename(name),
    buffer: await readFile(path),
  };
}

export async function beginLiteArchiveWithoutAutomaticDownloads(
  page,
  name,
  plaintext,
  { retainRawKeyBackup = false } = {},
) {
  await page.locator('#liteFilesInput').setInputFiles({
    name,
    mimeType: 'text/plain',
    buffer: Buffer.from(plaintext),
  });
  const backupAcknowledgement = page.getByTestId('lite-raw-key-backup-ack');
  await expect(backupAcknowledgement).not.toBeChecked();
  if (retainRawKeyBackup) {
    await backupAcknowledgement.check();
  }
  const createButton = page.locator('#liteCreateShardsBtn');
  await expect(createButton).toBeEnabled();

  const unexpectedDownloads = [];
  const onDownload = (download) => unexpectedDownloads.push(download);
  page.on('download', onDownload);
  try {
    await createButton.click();
    await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(7, {
      timeout: 60_000,
    });
    await page.waitForTimeout(250);
    expect(unexpectedDownloads).toHaveLength(0);
  } finally {
    page.off('download', onDownload);
  }

  await expect(backupAcknowledgement).toBeDisabled();
  await expect(backupAcknowledgement).not.toBeChecked();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Archive incomplete');
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(createButton).toBeDisabled();
}

export async function downloadEveryLiteExportRow(page, expectedCount) {
  const observedDownloads = [];
  const onDownload = (download) => observedDownloads.push(download);
  page.on('download', onDownload);
  try {
    for (let index = 0; index < expectedCount; index += 1) {
      const action = page.getByTestId(`lite-export-row-action-${index}`);
      await expect(action).toHaveText('Download');
      await action.click();
      await expect.poll(() => observedDownloads.length, { timeout: 30_000 }).toBe(index + 1);
      await expect(page.getByTestId(`lite-export-row-${index}`)).toContainText(
        'Download requested; re-import not verified',
      );
    }
    await page.waitForTimeout(100);
    expect(observedDownloads).toHaveLength(expectedCount);
    return await Promise.all(observedDownloads.map((download) => payloadFromDownload(download)));
  } finally {
    page.off('download', onDownload);
  }
}

export async function reimportLiteArtifacts(page, payloads) {
  const button = page.locator('#liteExportReimportBtn');
  await expect(button).toBeEnabled();
  await button.focus();
  await expect(button).toBeFocused();
  const [chooser] = await Promise.all([
    page.waitForEvent('filechooser'),
    button.press('Enter'),
  ]);
  await chooser.setFiles(payloads);
}

export async function downloadLiteExportRow(page, index) {
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByTestId(`lite-export-row-action-${index}`).click(),
  ]);
  await expect(page.getByTestId(`lite-export-row-${index}`)).toContainText(
    'Download requested; re-import not verified',
  );
  return payloadFromDownload(download);
}

export async function expectVerifiedLiteRows(page, count) {
  // A completed session is synchronously scrubbed from the export surface.
  // Assert the post-settlement checklist instead of racing the terminal row
  // render; partial sessions continue to expose their verified row states.
  if (count === 7) {
    await expect(page.getByTestId('lite-export-session')).toBeHidden({ timeout: 30_000 });
    await expect(page.getByTestId('lite-export-checklist')).toBeVisible();
    await expect(page.getByTestId('lite-export-checklist')).toContainText(
      'QVqcont-7 shard artifacts re-import verified',
      { timeout: 30_000 },
    );
    return;
  }
  if (count === 2) {
    await expect.poll(async () => {
      const states = await page.locator('.lite-export-session-state').allTextContents();
      const verifiedRows = states.filter(
        (state) => state.includes('Exact name, size, and SHA3-512 digest verified'),
      ).length;
      if (verifiedRows === 2) return true;
      return (await page.getByTestId('lite-export-checklist').innerText())
        .includes('Authorized 1-of-1 key backup re-import verified');
    }, { timeout: 30_000 }).toBe(true);
    return;
  }
  await expect.poll(async () => {
    const states = await page.locator('.lite-export-session-state').allTextContents();
    return states.filter((state) => state.includes('Exact name, size, and SHA3-512 digest verified')).length;
  }, { timeout: 30_000 }).toBe(count);
}

export async function parseDownloadedLiteShards(payloads) {
  const shardPayloads = payloads.filter((payload) => /\.qcont$/i.test(payload.name));
  expect(shardPayloads).toHaveLength(5);
  return Promise.all(shardPayloads.map((payload) => (
    parseLifecycleShard(new Uint8Array(payload.buffer), { strict: true })
  )));
}

export async function detachExactNode(page, id, slot) {
  await page.evaluate(({ nodeId, storageSlot }) => {
    const node = document.getElementById(nodeId);
    if (!node?.parentNode) throw new Error('test fixture node is unavailable');
    const marker = document.createComment(`qv-test-detached-${storageSlot}`);
    node.parentNode.insertBefore(marker, node);
    node.remove();
    window[storageSlot] = { marker, node };
  }, { nodeId: id, storageSlot: slot });
}

export async function detachExactNodeAfterExportMutation(page, id, slot) {
  await page.evaluate(({ nodeId, storageSlot }) => {
    const panel = document.getElementById('liteExportSessionPanel');
    if (!panel) throw new Error('test fixture export panel is unavailable');
    const observer = new MutationObserver(() => {
      const node = document.getElementById(nodeId);
      if (!node?.parentNode) return;
      observer.disconnect();
      const marker = document.createComment(`qv-test-detached-${storageSlot}`);
      node.parentNode.insertBefore(marker, node);
      node.remove();
      window[storageSlot] = { marker, node };
    });
    observer.observe(panel, {
      attributes: true,
      childList: true,
      characterData: true,
      subtree: true,
    });
  }, { nodeId: id, storageSlot: slot });
}

export async function restoreExactNode(page, slot) {
  await page.evaluate((storageSlot) => {
    const detached = window[storageSlot];
    if (!detached?.marker?.isConnected || detached.node?.isConnected) {
      throw new Error('test fixture detached node state is invalid');
    }
    detached.marker.replaceWith(detached.node);
    delete window[storageSlot];
  }, slot);
}

export async function dispatchPersistedPageTransition(page, type) {
  await page.evaluate((eventType) => {
    window.dispatchEvent(new PageTransitionEvent(eventType, { persisted: true }));
  }, type);
}

export function shortenHashForUi(hash) {
  return `${hash.slice(0, 6)}...${hash.slice(-6)}`;
}
