import {
  ARCHIVE_EXTERNAL_COPY_HAZARD,
  PRIVATE_KEY_EXTERNAL_COPY_HAZARD,
  REPO_ROOT,
  RESTORE_PLAINTEXT_EXTERNAL_COPY_HAZARD,
  assert,
  beginLiteArchiveWithoutAutomaticDownloads,
  buildQsigFixture,
  decryptFile,
  detachExactNode,
  detachExactNodeAfterExportMutation,
  dispatchPersistedPageTransition,
  downloadEveryLiteExportRow,
  downloadLiteExportRow,
  evaluateAndReleaseRestore,
  expect,
  expectNoHorizontalOverflow,
  expectVerifiedLiteRows,
  getBrowserFixtureSet,
  hashBytes,
  lastToast,
  mimeTypeForFilename,
  openArchiveReviewHub,
  openProMode,
  openProTab,
  parseDownloadedLiteShards,
  parseLifecycleShard,
  payloadFromDownload,
  reimportLiteArtifacts,
  restoreExactNode,
  restoreFromShards,
  test,
  wipeRestoreResult,
  zeroizeParsedLifecycleShard,
} from './support/phase1-ui-support.mjs';

let fixtures;

test.beforeAll(async () => {
  fixtures = await getBrowserFixtureSet();
});

test('stale outer Lite Restore refresh cannot repopulate cleared session presentation', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto('/');
  await page.locator('#liteTabRestore').click();
  await page.evaluate(() => {
    const originalArrayBuffer = Blob.prototype.arrayBuffer;
    let releaseRead;
    const gate = new Promise((resolve) => { releaseRead = resolve; });
    let delayed = false;
    window.__qvStaleRefreshReadStarted = false;
    window.__qvReleaseStaleRefreshRead = () => releaseRead();
    Blob.prototype.arrayBuffer = async function delayedOuterRestoreRefresh() {
      if (!delayed) {
        delayed = true;
        window.__qvStaleRefreshReadStarted = true;
        await gate;
      }
      return originalArrayBuffer.call(this);
    };
  });

  await page.locator('#liteShardsInput').setInputFiles(fixtures.strongPolicySatisfiedFiles);
  await expect.poll(
    () => page.evaluate(() => window.__qvStaleRefreshReadStarted),
  ).toBe(true);
  await dispatchPersistedPageTransition(page, 'pagehide');
  await page.evaluate(() => window.__qvReleaseStaleRefreshRead());
  await page.waitForTimeout(300);

  await expect(page.locator('#liteShardsInput')).toHaveValue('');
  await expect(page.locator('#shardsStatus')).toBeHidden();
  await expect(page.locator('#shardsStatusText')).toHaveText('No restore inputs selected');
  for (const selector of [
    '#liteRestoreArtifactIntake',
    '#liteRestorePreflightDecision',
    '#liteRestoreArchiveInspector',
  ]) {
    await expect(page.locator(selector)).toBeHidden();
    await expect(page.locator(selector)).toBeEmpty();
  }
  await expect(page.locator('#liteRestoreSuccessorSelection')).toBeHidden();
  await expect(page.locator('#liteRestoreSuccessorSelectionSummary')).toBeEmpty();
  await expect(page.locator('#liteRestoreSuccessorSelectionHelp')).toBeEmpty();
  await expect(page.locator('#liteRestoreStateSelection option')).toHaveCount(0);
  await expect(page.locator('#liteRestoreCohortSelection option')).toHaveCount(0);
  await expect(page.locator('#liteRestoreBundleSelection option')).toHaveCount(0);
  await expect(page.locator('#liteRestoreArchiveReviewRoot')).not.toHaveAttribute('open', '');
});

test('re-import control faults release verification ownership and selected File references', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'reimport-setter-fault-private-name.txt',
    'reimport setter fault release',
  );
  const first = await downloadLiteExportRow(page, 0);
  const second = await downloadLiteExportRow(page, 1);

  await page.evaluate((expectedNames) => {
    const disabledDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'disabled');
    const valueDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    if (!disabledDescriptor?.get || !valueDescriptor?.get) {
      throw new Error('native input accessors unavailable');
    }
    const input = document.getElementById('liteExportReimportInput');
    Object.defineProperty(input, 'disabled', {
      configurable: true,
      get() { return disabledDescriptor.get.call(this); },
      set() { throw new Error('fault-injected re-import disabled setter'); },
    });
    Object.defineProperty(input, 'value', {
      configurable: true,
      get() { return valueDescriptor.get.call(this); },
      set() { throw new Error('fault-injected re-import value setter'); },
    });

    const names = new Set(expectedNames);
    const originalPush = Array.prototype.push;
    window.__qvCapturedReimportArrays = [];
    window.__qvRestoreReimportArrayPush = () => { Array.prototype.push = originalPush; };
    Array.prototype.push = function captureReimportFiles(...items) {
      if (items.some((item) => item instanceof File && names.has(item.name))) {
        window.__qvCapturedReimportArrays.push(this);
      }
      return originalPush.apply(this, items);
    };
  }, [first.name, second.name]);

  await reimportLiteArtifacts(page, [first]);
  await expectVerifiedLiteRows(page, 1);
  await page.locator('#liteExportReimportInput').evaluate((input) => {
    delete input.disabled;
  });
  await reimportLiteArtifacts(page, [second]);
  await expectVerifiedLiteRows(page, 2);
  const capturedLengths = await page.evaluate(() => {
    window.__qvRestoreReimportArrayPush();
    const input = document.getElementById('liteExportReimportInput');
    const filesGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'files')?.get;
    const inputFileCount = filesGetter ? Number(filesGetter.call(input)?.length || 0) : -1;
    delete input.disabled;
    delete input.value;
    return {
      capturedLengths: window.__qvCapturedReimportArrays.map((files) => files.length),
      inputFileCount,
    };
  });
  expect(capturedLengths.capturedLengths.length).toBeGreaterThanOrEqual(2);
  expect(capturedLengths.capturedLengths.every((length) => length === 0)).toBe(true);
  expect(capturedLengths.inputFileCount).toBe(0);
  await expect(page.getByTestId('operations-log')).not.toContainText(
    'Artifact re-import verification is already active',
  );
});

test('explicit cancel and pagehide settle Lite custody despite raw-ack and input setter faults', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');

  const installSetterFaults = async () => {
    await page.evaluate(() => {
      const checkedDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'checked');
      const valueDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
      const acknowledgement = document.getElementById('liteRetainRawKeyAck');
      const input = document.getElementById('liteFilesInput');
      Object.defineProperty(acknowledgement, 'checked', {
        configurable: true,
        get() { return checkedDescriptor.get.call(this); },
        set() { throw new Error('fault-injected acknowledgement setter'); },
      });
      Object.defineProperty(input, 'value', {
        configurable: true,
        get() { return valueDescriptor.get.call(this); },
        set() { throw new Error('fault-injected plaintext input setter'); },
      });
    });
  };
  const removeSetterFaults = async () => {
    await page.evaluate(() => {
      delete document.getElementById('liteRetainRawKeyAck').checked;
      delete document.getElementById('liteFilesInput').value;
    });
  };

  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'explicit-cancel-setter-fault.txt',
    'explicit cancellation survives setters',
  );
  await installSetterFaults();
  await page.getByTestId('lite-export-cancel').click();
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.locator('#liteTabRestore')).toBeEnabled();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');

  await removeSetterFaults();
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'pagehide-setter-fault.txt',
    'pagehide cancellation survives setters',
  );
  await installSetterFaults();
  await dispatchPersistedPageTransition(page, 'pagehide');
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(0);
  await expect(page.locator('#liteTabRestore')).toBeEnabled();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');

  await removeSetterFaults();
  await page.locator('#liteFilesInput').setInputFiles({
    name: 'post-fault-clean-selection.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('post fault clean selection'),
  });
  await expect(page.locator('#liteCreateShardsBtn')).toBeEnabled();
});

test('Lite Restore blocks the native click when pagehide fires from the output anchor setter', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await page.locator('#liteTabRestore').click();
  await page.locator('#liteShardsInput').setInputFiles(fixtures.strongPolicySatisfiedFiles);
  const restoreButton = page.locator('#liteRestoreBtn');
  await expect(restoreButton).toBeEnabled({ timeout: 30_000 });

  await page.evaluate(() => {
    const descriptor = Object.getOwnPropertyDescriptor(HTMLAnchorElement.prototype, 'download');
    const originalClick = HTMLAnchorElement.prototype.click;
    window.__qvRestoreDownloadSetter = () => {
      Object.defineProperty(HTMLAnchorElement.prototype, 'download', descriptor);
      HTMLAnchorElement.prototype.click = originalClick;
    };
    window.__qvRestoreAnchorClickCount = 0;
    let fired = false;
    Object.defineProperty(HTMLAnchorElement.prototype, 'download', {
      configurable: descriptor.configurable,
      enumerable: descriptor.enumerable,
      get: descriptor.get,
      set(value) {
        descriptor.set.call(this, value);
        if (!fired) {
          fired = true;
          window.__qvRestoreSetterPagehideFired = true;
          window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
        }
      },
    });
    HTMLAnchorElement.prototype.click = function countGuardedRestoreClick() {
      window.__qvRestoreAnchorClickCount += 1;
      return originalClick.call(this);
    };
  });

  const downloads = [];
  const onDownload = (download) => downloads.push(download);
  page.on('download', onDownload);
  try {
    await restoreButton.click();
    await expect.poll(
      () => page.evaluate(() => window.__qvRestoreSetterPagehideFired === true),
      { timeout: 60_000 },
    ).toBe(true);
    await expect(page.getByTestId('operations-log')).toContainText(
      'Lite Restore was cancelled; no new plaintext output was released after cancellation',
    );
    expect(downloads).toHaveLength(0);
    expect(await page.evaluate(() => window.__qvRestoreAnchorClickCount)).toBe(0);
    await expect(page.locator('#liteRestoreResult')).toBeHidden();
    await expect(page.locator('#liteTabProtect')).toBeEnabled();
  } finally {
    page.off('download', onDownload);
    await page.evaluate(() => window.__qvRestoreDownloadSetter?.());
  }
});

test('pagehide after the native Restore click cannot resurrect stale success presentation', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await page.locator('#liteTabRestore').click();
  await page.locator('#liteShardsInput').setInputFiles(fixtures.strongPolicySatisfiedFiles);
  const restoreButton = page.locator('#liteRestoreBtn');
  await expect(restoreButton).toBeEnabled({ timeout: 30_000 });

  await page.evaluate(() => {
    const originalClick = HTMLAnchorElement.prototype.click;
    window.__qvRestoreClickAfterPagehide = () => {
      HTMLAnchorElement.prototype.click = originalClick;
    };
    let fired = false;
    HTMLAnchorElement.prototype.click = function pagehideAfterNativeRestoreClick() {
      const result = originalClick.call(this);
      if (!fired) {
        fired = true;
        window.__qvRestorePostClickPagehideFired = true;
        window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
      }
      return result;
    };
  });

  const downloads = [];
  const onDownload = (download) => downloads.push(download);
  page.on('download', onDownload);
  try {
    await restoreButton.click();
    await expect.poll(
      () => page.evaluate(() => window.__qvRestorePostClickPagehideFired === true),
      { timeout: 60_000 },
    ).toBe(true);
    await expect(page.getByTestId('operations-log')).toContainText(
      'Lite Restore was cancelled; no new plaintext output was released after cancellation',
    );
    await page.waitForTimeout(250);
    expect(downloads.length).toBeLessThanOrEqual(1);
    await expect(page.locator('#liteRestoreResult')).toBeHidden();
    await expect(page.getByTestId('operations-log')).not.toContainText(
      'Container restored successfully from a policy-satisfying archive cohort',
    );
    await expect(page.locator('#liteExternalCopyWarningSummary')).toContainText(
      RESTORE_PLAINTEXT_EXTERNAL_COPY_HAZARD,
    );
  } finally {
    page.off('download', onDownload);
    await page.evaluate(() => window.__qvRestoreClickAfterPagehide?.());
  }
});

test('pagehide from Restore logging prevents later plaintext decryption work', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await page.locator('#liteTabRestore').click();
  await page.locator('#liteShardsInput').setInputFiles(fixtures.strongPolicySatisfiedFiles);
  const restoreButton = page.locator('#liteRestoreBtn');
  await expect(restoreButton).toBeEnabled({ timeout: 30_000 });

  await page.evaluate(() => {
    const originalArrayBuffer = Blob.prototype.arrayBuffer;
    const logElement = document.getElementById('log');
    const originalAppendChild = logElement.appendChild;
    window.__qvRestoreLoggingFault = () => {
      Blob.prototype.arrayBuffer = originalArrayBuffer;
      logElement.appendChild = originalAppendChild;
    };
    window.__qvReadsAfterRestoreLogPagehide = 0;
    window.__qvRestoreLogPagehideFired = false;
    Blob.prototype.arrayBuffer = async function countReadsAfterRestoreCancellation() {
      if (window.__qvRestoreLogPagehideFired) {
        window.__qvReadsAfterRestoreLogPagehide += 1;
      }
      return originalArrayBuffer.call(this);
    };
    logElement.appendChild = function pagehideFromRestoreSelectionLog(node) {
      const result = originalAppendChild.call(this, node);
      if (
        !window.__qvRestoreLogPagehideFired &&
        String(node?.textContent || '').includes('Selected archiveId:')
      ) {
        window.__qvRestoreLogPagehideFired = true;
        window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
      }
      return result;
    };
  });

  const downloads = [];
  const onDownload = (download) => downloads.push(download);
  page.on('download', onDownload);
  try {
    await restoreButton.click();
    await expect.poll(
      () => page.evaluate(() => window.__qvRestoreLogPagehideFired),
      { timeout: 60_000 },
    ).toBe(true);
    await expect(page.getByTestId('operations-log')).toContainText(
      'Lite Restore was cancelled; no new plaintext output was released after cancellation',
    );
    expect(await page.evaluate(() => window.__qvReadsAfterRestoreLogPagehide)).toBe(0);
    expect(downloads).toHaveLength(0);
    await expect(page.locator('#liteRestoreResult')).toBeHidden();
  } finally {
    page.off('download', onDownload);
    await page.evaluate(() => window.__qvRestoreLoggingFault?.());
  }
});

test('pagehide inside a Lite Restore failure renderer cannot leave stale error DOM', async ({ page }) => {
  await page.goto('/');
  await page.locator('#liteTabRestore').click();
  await page.locator('#liteShardsInput').setInputFiles(fixtures.strongPolicyFailFiles);
  const restoreButton = page.locator('#liteRestoreBtn');
  await expect(restoreButton).toBeDisabled();

  await page.evaluate(() => {
    const panel = document.getElementById('liteRestoreInlineError');
    const originalReplaceChildren = panel.replaceChildren;
    window.__qvRestoreFailureRenderer = () => { panel.replaceChildren = originalReplaceChildren; };
    let fired = false;
    panel.replaceChildren = function pagehideFromFailureRenderer(...children) {
      const result = originalReplaceChildren.apply(this, children);
      if (!fired) {
        fired = true;
        window.__qvRestoreFailurePagehideFired = true;
        window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
      }
      return result;
    };
  });

  try {
    await restoreButton.evaluate((button) => {
      button.disabled = false;
      button.click();
    });
    await expect.poll(
      () => page.evaluate(() => window.__qvRestoreFailurePagehideFired === true),
      { timeout: 60_000 },
    ).toBe(true);
    await expect(page.locator('#liteTabProtect')).toBeEnabled();
    await expect(page.getByTestId('lite-restore-inline-error')).toBeHidden();
    await expect(page.getByTestId('lite-restore-inline-error')).toBeEmpty();
    await expect(page.locator('#liteRestoreResult')).toBeHidden();
  } finally {
    await page.evaluate(() => window.__qvRestoreFailureRenderer?.());
  }
});

test('failed Restore URL revocation remains accounted and poisons later Lite publication', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await page.locator('#liteTabRestore').click();
  await page.locator('#liteShardsInput').setInputFiles(fixtures.strongPolicySatisfiedFiles);
  const restoreButton = page.locator('#liteRestoreBtn');
  await expect(restoreButton).toBeEnabled({ timeout: 30_000 });

  await page.evaluate(() => {
    const originalRevoke = URL.revokeObjectURL;
    window.__qvRestoreUrlRevocation = () => { URL.revokeObjectURL = originalRevoke; };
    window.__qvRestoreRevokeAttempts = 0;
    URL.revokeObjectURL = () => {
      window.__qvRestoreRevokeAttempts += 1;
      throw new Error('fault-injected Restore URL revocation failure');
    };
  });

  const downloads = [];
  const onDownload = (download) => downloads.push(download);
  page.on('download', onDownload);
  try {
    await restoreButton.click();
    await expect(page.getByTestId('operations-log')).toContainText(
      'Lite restore output publication failed.',
      { timeout: 60_000 },
    );
    await page.waitForTimeout(250);
    const firstDownloadCount = downloads.length;
    expect(firstDownloadCount).toBeLessThanOrEqual(1);
    await expect(page.getByTestId('operations-log')).not.toContainText(
      'Container restored successfully from a policy-satisfying archive cohort',
    );
    const warning = page.locator('#liteExternalCopyWarningSummary');
    await expect(warning).toContainText(RESTORE_PLAINTEXT_EXTERNAL_COPY_HAZARD);
    await expect(warning).toContainText('Best-effort cleanup remains pending for 1 bounded in-page object-URL capability');
    await expect(warning).toContainText('No further Lite publication is allowed in this page');

    await restoreButton.evaluate((button) => {
      button.disabled = false;
      button.click();
    });
    await expect(lastToast(page)).toContainText('Lite publication is unavailable in this page');
    await page.waitForTimeout(250);
    expect(downloads).toHaveLength(firstDownloadCount);
  } finally {
    page.off('download', onDownload);
    await page.evaluate(() => {
      window.__qvRestoreUrlRevocation?.();
      window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
    });
  }
});

test('Lite Restore preserves valid zero-byte QVPACK entries under the publication profile', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await page.locator('#liteFilesInput').setInputFiles([
    {
      name: 'empty-preservation-entry.bin',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(0),
    },
    {
      name: 'nonempty-preservation-entry.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('preserved companion entry'),
    },
  ]);
  await expect(page.locator('#liteCreateShardsBtn')).toBeEnabled();
  await page.locator('#liteCreateShardsBtn').click();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(7, {
    timeout: 60_000,
  });
  const archivePayloads = await downloadEveryLiteExportRow(page, 7);
  await reimportLiteArtifacts(page, archivePayloads);
  await expectVerifiedLiteRows(page, 7);

  await page.locator('#liteTabRestore').click();
  await page.locator('#liteShardsInput').setInputFiles(
    archivePayloads.filter((payload) => /\.qcont$/i.test(payload.name)),
  );
  const restoreButton = page.locator('#liteRestoreBtn');
  await expect(restoreButton).toBeEnabled({ timeout: 30_000 });

  const downloads = [];
  const onDownload = (download) => downloads.push(download);
  page.on('download', onDownload);
  try {
    await restoreButton.click();
    await expect.poll(() => downloads.length, { timeout: 60_000 }).toBe(2);
    const restored = await Promise.all(downloads.map((download) => payloadFromDownload(download)));
    const emptyEntry = restored.find((entry) => entry.name === 'empty-preservation-entry.bin');
    expect(emptyEntry).toBeDefined();
    expect(emptyEntry.buffer).toHaveLength(0);
    await expect(page.getByTestId('operations-log')).toContainText(
      'Container restored successfully from a policy-satisfying archive cohort',
    );
  } finally {
    page.off('download', onDownload);
  }
});

test('two Lite archives require 14 individual downloads and exact re-import before key settlement', async ({ page }) => {
  test.setTimeout(240_000);
  await page.goto('/');
  await expect(page.locator('script[type="module"][src*="assets/main.js"]')).toHaveAttribute('integrity', /.+/);

  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'lite-key-domain-one.txt',
    'first Lite archive key domain',
  );
  const firstPayloads = await downloadEveryLiteExportRow(page, 7);
  firstPayloads.forEach((payload) => {
    expect(payload.name).toMatch(/^qv-[0-9a-f]{32}-(?:shard-[0-9]{2}-of-[0-9]{2}\.qcont|archive-state\.json|lifecycle-bundle\.json)$/);
    expect(payload.name).not.toContain('lite-key-domain-one');
  });
  await expectVerifiedLiteRows(page, 0);
  await expect(page.locator('#liteCreateShardsBtn')).toBeDisabled();
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();

  // A missing required artifact keeps the operation key provisional and blocks
  // another create even after every download was individually requested.
  await reimportLiteArtifacts(page, firstPayloads.slice(0, -1));
  await expectVerifiedLiteRows(page, 6);
  await expect(page.locator('#liteCreateShardsBtn')).toBeDisabled();
  await expect(page.getByTestId('lite-export-session-status')).toContainText('6 of 7');
  await reimportLiteArtifacts(page, firstPayloads.slice(-1));
  await expectVerifiedLiteRows(page, 7);
  await expect(page.getByTestId('lite-raw-key-backup-ack')).toBeEnabled();
  await expect(page.getByTestId('lite-raw-key-backup-ack')).not.toBeChecked();
  await expect(page.getByTestId('lite-export-checklist')).toContainText('Threshold-only recovery preserved');
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();

  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'lite-key-domain-two.txt',
    'second Lite archive key domain',
    { retainRawKeyBackup: true },
  );
  const secondPayloads = await downloadEveryLiteExportRow(page, 7);
  secondPayloads.forEach((payload) => {
    expect(payload.name).toMatch(/^qv-[0-9a-f]{32}-(?:shard-[0-9]{2}-of-[0-9]{2}\.qcont|archive-state\.json|lifecycle-bundle\.json)$/);
    expect(payload.name).not.toContain('lite-key-domain-two');
  });
  expect([...firstPayloads, ...secondPayloads]).toHaveLength(14);
  expect(new Set([...firstPayloads, ...secondPayloads].map((payload) => payload.name)).size).toBe(14);
  await reimportLiteArtifacts(page, secondPayloads);
  await expectVerifiedLiteRows(page, 7);
  await expect(page.locator('#liteDownloadKeysBtn')).toBeVisible();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeVisible();
  await expect(page.locator('#liteFilesInput')).toBeDisabled();
  await expect(page.getByTestId('lite-export-checklist')).toContainText('Authorized 1-of-1 key backup pending');

  const firstShards = await parseDownloadedLiteShards(firstPayloads);
  const secondShards = await parseDownloadedLiteShards(secondPayloads);
  let firstRestore = null;
  let secondRestore = null;

  try {
    const firstMetadata = firstShards[0].metaJSON;
    const secondMetadata = secondShards[0].metaJSON;
    expect(firstMetadata.privateKeyHash).toMatch(/^[0-9a-f]{128}$/);
    expect(secondMetadata.privateKeyHash).toMatch(/^[0-9a-f]{128}$/);
    expect(firstMetadata.keyCommitmentHex).toMatch(/^[0-9a-f]{64}$/);
    expect(secondMetadata.keyCommitmentHex).toMatch(/^[0-9a-f]{64}$/);
    expect(firstMetadata.privateKeyHash).not.toBe(secondMetadata.privateKeyHash);
    expect(firstMetadata.keyCommitmentHex).not.toBe(secondMetadata.keyCommitmentHex);

    firstRestore = await restoreFromShards(firstShards, { onLog: () => {}, onError: () => {} });
    secondRestore = await restoreFromShards(secondShards, { onLog: () => {}, onError: () => {} });
    expect(firstRestore.qkeyOk).toBe(true);
    expect(secondRestore.qkeyOk).toBe(true);

    await assert.rejects(() => decryptFile(firstRestore.qencBytes, secondRestore.privKey));
    await assert.rejects(() => decryptFile(secondRestore.qencBytes, firstRestore.privKey));

    await expect(page.locator('#ctx-pub-status')).toHaveText('Loaded');
    await expect(page.locator('#ctx-sec-status')).toHaveText('Loaded');

    const unexpectedKeyDownloads = [];
    const onKeyDownload = (download) => unexpectedKeyDownloads.push(download);
    page.on('download', onKeyDownload);
    try {
      await page.locator('#liteDownloadKeysBtn').click();
      await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(2);
      await page.waitForTimeout(100);
      expect(unexpectedKeyDownloads).toHaveLength(0);
    } finally {
      page.off('download', onKeyDownload);
    }
    await expect(page.getByTestId('lite-raw-key-backup-ack')).toBeDisabled();
    await expect(page.getByTestId('lite-raw-key-backup-ack')).not.toBeChecked();
    await expect(page.locator('#liteCreateShardsBtn')).toBeDisabled();
    const backupPayloads = await downloadEveryLiteExportRow(page, 2);
    const privateBackup = backupPayloads.find((payload) => /-private\.qkey$/i.test(payload.name));
    const publicBackup = backupPayloads.find((payload) => /-public\.qkey$/i.test(payload.name));
    assert.ok(privateBackup, 'latest Lite private-key backup was not downloaded');
    assert.ok(publicBackup, 'latest Lite public-key backup was not downloaded');
    backupPayloads.forEach((payload) => {
      expect(payload.name).toMatch(/^qv-[0-9a-f]{32}-(?:private|public)\.qkey$/);
    });

    await reimportLiteArtifacts(page, backupPayloads);
    await expectVerifiedLiteRows(page, 2);
    await expect(page.getByTestId('lite-export-checklist')).toContainText('Authorized 1-of-1 key backup re-import verified');

    const backedUpPrivateKeyHash = await hashBytes(new Uint8Array(privateBackup.buffer));
    const backedUpPublicKeyHash = await hashBytes(new Uint8Array(publicBackup.buffer));
    expect(backedUpPrivateKeyHash).toBe(secondMetadata.privateKeyHash);
    expect(backedUpPrivateKeyHash).not.toBe(firstMetadata.privateKeyHash);

    const operationsLog = page.getByTestId('operations-log');
    await expect(operationsLog).not.toContainText(firstMetadata.privateKeyHash);
    await expect(operationsLog).not.toContainText(secondMetadata.privateKeyHash);
    await expect(operationsLog).not.toContainText(backedUpPublicKeyHash);
    const bodyText = await page.locator('body').innerText();
    expect(bodyText).not.toContain(firstMetadata.privateKeyHash);
    expect(bodyText).not.toContain(secondMetadata.privateKeyHash);
    expect(bodyText).not.toContain(backedUpPublicKeyHash);
    const exportPanelText = await page.getByTestId('lite-export-session').innerText();
    backupPayloads.forEach((payload) => expect(exportPanelText).not.toContain(payload.name));
    await expect(page.locator('#ctx-pub-status')).toHaveText('Not Loaded');
    await expect(page.locator('#ctx-sec-status')).toHaveText('Not Loaded');
    await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  } finally {
    wipeRestoreResult(firstRestore);
    wipeRestoreResult(secondRestore);
    firstShards.forEach(zeroizeParsedLifecycleShard);
    secondShards.forEach(zeroizeParsedLifecycleShard);
  }
});


test('restore rejects an uploaded lifecycle bundle that belongs to a different archive cohort', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.lifecycleBundleMismatchFiles);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeDisabled();
  await expect(page.getByTestId('restore-selection-summary')).toContainText(
    'Successor restore selection could not be derived'
  );
  await expect(page.getByTestId('restore-selection-help')).toContainText(
    'Uploaded lifecycle bundle does not match any loaded successor shard'
  );
  await expect(page.getByTestId('restore-result')).toBeHidden();
});
