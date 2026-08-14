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

test('advanced entropy collection shows heuristic progress and success copy without bit estimates', async ({ page }) => {
  await openProMode(page);
  await page.getByTestId('tab-create').click();

  await page.getByTestId('advanced-entropy-btn').click();

  const entropyPanel = page.getByTestId('entropy-status');
  await expect(entropyPanel).toBeVisible();

  const heuristicNote = page.getByTestId('entropy-heuristic-note');
  await expect(heuristicNote).toBeVisible();
  await expect(heuristicNote).toContainText('This is not a measured cryptographic guarantee.');

  const entropyText = page.getByTestId('entropy-text');
  await expect(entropyText).not.toContainText('bits');

  for (let i = 0; i < 130; i += 1) {
    await page.mouse.move(90 + (i % 50), 70 + (i % 30));
  }

  await expect(entropyText).toContainText('Supplemental entropy collected and mixed into next key generation.', { timeout: 35000 });
  await expect(entropyText).not.toContainText('64-byte');
  await expect(entropyText).not.toContainText('Est.');
});

test('scoped workflow busy leaves sidebar navigation and log toggle enabled', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('script[type="module"][src*="assets/main.js"]')).toHaveAttribute('integrity', /.+/);

  await page.evaluate(() => {
    const root = document.getElementById('liteViewProtect');
    if (!root) return;
    root.setAttribute('aria-busy', 'true');
    root.querySelectorAll('button, input:not([type="hidden"]), select, textarea').forEach((el) => {
      el.disabled = true;
    });
  });

  await expect(page.locator('#liteCreateShardsBtn')).toBeDisabled();
  await expect(page.locator('#liteDownloadKeysBtn')).toBeDisabled();
  await expect(page.locator('#liteTabRestore')).not.toBeDisabled();
  await expect(page.locator('#liteTabProtect')).not.toBeDisabled();
  await expect(page.getByTestId('mode-toggle')).toBeEnabled();
  await expect(page.locator('#logToggleBtn')).toBeEnabled();
  await expect(page.locator('#sidebar-selftest')).toBeEnabled();
});

test('browser cryptographic self-test runs only browser-compatible cases and passes', async ({ page }) => {
  test.setTimeout(180000);
  const failedCliModuleRequests = [];
  page.on('requestfailed', (request) => {
    if (/\/cli\/qv\.js(?:$|\?)/.test(request.url())) failedCliModuleRequests.push(request.url());
  });

  await page.goto('/');
  await page.getByTestId('operations-log').waitFor({ state: 'attached' });
  await page.locator('#sidebar-selftest').click();
  await expect(page.getByTestId('operations-log')).toContainText(/Self-test PASS \(\d+\/\d+\)/, {
    timeout: 170000,
  });
  expect(failedCliModuleRequests).toEqual([]);
});

test('lite tablist supports roving keyboard navigation', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('script[type="module"][src*="assets/main.js"]')).toHaveAttribute('integrity', /.+/);

  await page.locator('#liteTabProtect').focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('#liteTabRestore')).toBeFocused();
  await expect(page.locator('#liteTabRestore')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#liteShardsInput')).toBeVisible();
  await expect(page.locator('#liteTabProtect')).toHaveAttribute('tabindex', '-1');

  await page.keyboard.press('Home');
  await expect(page.locator('#liteTabProtect')).toBeFocused();
  await expect(page.locator('#liteTabProtect')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#liteFilesInput')).toBeVisible();
});

test('pro tablist supports arrow home end and explicit activation keys', async ({ page }) => {
  await openProMode(page);

  await page.getByTestId('tab-create').focus();
  await page.keyboard.press('End');
  await expect(page.getByTestId('tab-restore')).toBeFocused();
  await expect(page.getByTestId('tab-restore')).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByTestId('restore-input')).toBeVisible();
  await expect(page.getByTestId('pro-workflow-active')).toContainText('Restore');

  await page.keyboard.press('ArrowLeft');
  await expect(page.getByTestId('tab-reshare')).toBeFocused();
  await expect(page.getByTestId('tab-reshare')).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByTestId('reshare-input')).toBeVisible();

  await page.getByTestId('tab-restore').focus();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('tab-restore')).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByTestId('restore-input')).toBeVisible();

  await page.keyboard.press('Home');
  await expect(page.getByTestId('tab-create')).toBeFocused();
  await expect(page.getByTestId('tab-create')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#proViewIdentity')).toBeVisible();
  await expect(page.locator('#proViewEncryption')).toBeVisible();
  await expect(page.locator('#proViewDistribution')).toBeVisible();
  await expect(page.getByTestId('pro-workflow-active')).toContainText('Create');
});

test('dropzone file inputs expose a visible focus hook on the drop target', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('script[type="module"][src*="assets/main.js"]')).toHaveAttribute('integrity', /.+/);

  await page.locator('#liteTabRestore').click();
  await page.locator('#liteShardsInput').focus();

  const focusStyle = await page.locator('#liteShardsDropzone').evaluate((element) => {
    const style = window.getComputedStyle(element);
    return {
      outlineStyle: style.outlineStyle,
      outlineWidth: Number.parseFloat(style.outlineWidth),
      boxShadow: style.boxShadow,
    };
  });

  expect(focusStyle.outlineStyle).toBe('solid');
  expect(focusStyle.outlineWidth).toBeGreaterThanOrEqual(2);
  expect(focusStyle.boxShadow).not.toBe('none');
});

test('policy consequence previews update in Lite Create and Pro Split', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('script[type="module"][src*="assets/main.js"]')).toHaveAttribute('integrity', /.+/);

  const litePreview = page.getByTestId('lite-policy-consequence');
  await expect(litePreview).toContainText('Restore may release plaintext without archive-approval signature.');
  await expect(litePreview).toContainText('Integrity is checked; archive approval is not claimed.');
  await expect(litePreview).toHaveClass(/warning/);

  await page.locator('#liteAuthPolicy').selectOption('any-signature');
  await expect(litePreview).toContainText('Restore requires at least one valid archive-approval signature matched by an external signer pin.');
  await expect(litePreview).toContainText('Maintenance, source-evidence, and timestamp evidence do not satisfy this policy.');
  await expect(litePreview).toHaveClass(/informational/);
  await expect.poll(async () => litePreview.evaluate((element) => {
    const rect = element.getBoundingClientRect();
    const style = window.getComputedStyle(element);
    return { display: style.display, width: Math.round(rect.width), height: Math.round(rect.height) };
  })).toMatchObject({ display: 'block', width: expect.any(Number), height: expect.any(Number) });
  await expect.poll(async () => litePreview.evaluate((element) => element.getBoundingClientRect().width)).toBeGreaterThan(200);

  await page.locator('#liteAuthPolicy').selectOption('strong-pq-signature');
  await expect(litePreview).toContainText('Restore requires a strong PQ archive-approval signature over the archive-state descriptor matched by an external signer pin.');
  await expect(litePreview).toContainText('Embedded or bundled signer material alone is ignored for policy.');
  await expect(litePreview).toHaveClass(/strict/);

  await openProMode(page);
  await page.locator('#proTabDistribution').click();
  const proPreview = page.getByTestId('pro-policy-consequence');
  await expect(proPreview).toContainText('Restore requires a strong PQ archive-approval signature over the archive-state descriptor matched by an external signer pin.');
  await expect(proPreview).toHaveClass(/strict/);

  await page.locator('#proAuthPolicy').selectOption('integrity-only');
  await expect(proPreview).toContainText('Restore may release plaintext without archive-approval signature.');
  await expect(proPreview).toHaveClass(/warning/);

  await page.locator('#proAuthPolicy').selectOption('any-signature');
  await expect(proPreview).toContainText('Restore requires at least one valid archive-approval signature matched by an external signer pin.');
  await expect(proPreview).toHaveClass(/informational/);
  await expect.poll(async () => proPreview.evaluate((element) => element.getBoundingClientRect().width)).toBeGreaterThan(200);
});

test('Lite create rejects noninteger configuration and oversized plaintext before key ownership', async ({ page }) => {
  await page.goto('/');
  await page.locator('#liteFilesInput').setInputFiles({
    name: 'bounded-preflight-private-name.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('x'),
  });

  const createButton = page.locator('#liteCreateShardsBtn');
  const nInput = page.locator('#liteN');
  const thresholdInput = page.locator('#liteThreshold');
  const setNumberValue = async (locator, value) => {
    await locator.evaluate((element, nextValue) => {
      element.value = nextValue;
      element.dispatchEvent(new Event('input', { bubbles: true }));
    }, value);
  };

  for (const value of ['4', '26', '5.5']) {
    await setNumberValue(nInput, value);
    await expect(createButton).toBeDisabled();
  }
  await setNumberValue(nInput, '5');
  for (const value of ['49', '91', '60.5']) {
    await setNumberValue(thresholdInput, value);
    await expect(createButton).toBeDisabled();
  }

  await setNumberValue(thresholdInput, '90');
  await expect(page.locator('#thresholdText')).toHaveText('Configuration Error');
  await expect(createButton).toBeDisabled();

  await setNumberValue(thresholdInput, '60');
  await expect(createButton).toBeEnabled();

  await page.locator('#liteAuthPolicy').evaluate((element) => {
    element.value = '';
    element.dispatchEvent(new Event('change', { bubbles: true }));
  });
  await expect(createButton).toBeDisabled();
  await page.locator('#liteAuthPolicy').selectOption('integrity-only');
  await expect(createButton).toBeEnabled();

  const rejectedName = 'oversized-selection-secret-name.bin';
  await page.locator('#liteFilesInput').setInputFiles({
    name: rejectedName,
    mimeType: 'application/octet-stream',
    buffer: Buffer.alloc((8 * 1024 * 1024) + 1, 0x5a),
  });
  await expect(createButton).toBeDisabled();
  await expect(page.locator('#liteFilesList')).toContainText('exceeds the fixed Lite browser input profile');
  await expect(page.locator('#liteFilesInput')).toHaveValue('');

  // Install a FileList without dispatching the normal change event so the
  // click handler's independent profile check is exercised directly.
  const handlerRejectedName = 'handler-preflight-secret-name.bin';
  await page.locator('#liteFilesInput').evaluate((element, name) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File(
      [new Uint8Array((8 * 1024 * 1024) + 1)],
      name,
      { type: 'application/octet-stream' },
    ));
    element.files = transfer.files;
  }, handlerRejectedName);
  await createButton.evaluate((element) => { element.disabled = false; });
  await createButton.click();
  await expect(page.locator('#liteFilesInput')).toHaveValue('');
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  const bodyText = await page.locator('body').innerText();
  expect(bodyText).not.toContain(rejectedName);
  expect(bodyText).not.toContain(handlerRejectedName);
  await expect(page.getByTestId('operations-log')).not.toContainText(rejectedName);
  await expect(page.getByTestId('operations-log')).not.toContainText(handlerRejectedName);
});

test('Lite raw-key backup is default-off and requires a fresh threshold-bypass acknowledgement', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto('/');
  await expect(page.locator('script[type="module"][src*="assets/main.js"]')).toHaveAttribute('integrity', /.+/);

  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();

  const backupWarning = page.getByTestId('lite-raw-key-backup-warning');
  const backupAcknowledgement = page.getByTestId('lite-raw-key-backup-ack');
  await expect(backupWarning).toContainText('raw ML-KEM private key');
  await expect(backupWarning).toContainText('unilateral 1-of-1 recovery root');
  await expect(backupWarning).toContainText('bypasses the shard threshold');
  await expect(backupAcknowledgement).not.toBeChecked();

  const custody = page.getByTestId('lite-custody-guidance');
  await expect(custody).toBeVisible();
  await expect(custody).toContainText('independent shard custody');
  await expect(custody).toContainText('Retain the archive-state descriptor');
  await expect(custody).toContainText('Pro Attach');
  await expect(custody).toContainText('Optional 1-of-1 Key Backup');
  await expect(custody).toContainText('bypasses the shard threshold');
  await expect(custody).toContainText(/optional/i);
  await expect(custody).toContainText('not storage confirmation');

  const createBtn = page.locator('#liteCreateShardsBtn');
  await expect(createBtn).toBeDisabled();

  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'cancelled-export-private-name.txt',
    'cancelled export payload',
  );
  const exportPanel = page.getByTestId('lite-export-session');
  await expect(exportPanel).toContainText('temporarily holds the operation key and a complete recovery set');
  await expect(exportPanel).toContainText('does not prove durable storage');
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(7);
  await expect(page.getByTestId('lite-export-checklist')).toBeHidden();

  await page.getByTestId('lite-export-cancel').click();
  await expect(exportPanel).toBeHidden();
  await expect(createBtn).toBeDisabled();
  await expect(page.locator('#liteFilesInput')).toHaveValue('');
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(backupAcknowledgement).not.toBeChecked();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  await expect(page.getByTestId('operations-log')).not.toContainText('cancelled-export-private-name.txt');

  await page.locator('#liteFilesInput').setInputFiles({
    name: 'fresh-selection-after-cancel.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('fresh'),
  });
  await expect(createBtn).toBeEnabled();
});

test('a pending acknowledged key blocks supersession until explicit export or discard', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'pending-key-decision-private-name.txt',
    'pending key custody decision',
    { retainRawKeyBackup: true },
  );
  const payloads = await downloadEveryLiteExportRow(page, 7);
  await reimportLiteArtifacts(page, payloads);
  await expectVerifiedLiteRows(page, 7);

  const createButton = page.locator('#liteCreateShardsBtn');
  const plaintextInput = page.locator('#liteFilesInput');
  const acknowledgement = page.getByTestId('lite-raw-key-backup-ack');
  const exportButton = page.locator('#liteDownloadKeysBtn');
  const discardButton = page.locator('#liteDiscardKeysBtn');
  await expect(page.locator('#keyStatus .status-text')).toContainText(
    'Pending 1-of-1 key decision blocks the next archive',
  );
  await expect(exportButton).toBeVisible();
  await expect(discardButton).toBeVisible();
  await expect(createButton).toBeDisabled();
  await expect(plaintextInput).toBeDisabled();
  await expect(acknowledgement).toBeDisabled();

  // Disabled controls are only a presentation boundary. Force the handler to
  // run and prove the controller itself refuses to supersede pending material.
  await createButton.evaluate((button) => { button.disabled = false; });
  await createButton.click();
  await expect(exportButton).toBeVisible();
  await expect(discardButton).toBeVisible();
  await expect(lastToast(page)).toContainText('before creating another archive');

  await page.getByTestId('mode-toggle-control').click();
  await expect(page.getByTestId('mode-toggle')).not.toBeChecked();
  await expect(exportButton).toBeVisible();
  await expect(lastToast(page)).toContainText('before switching modes');

  await discardButton.click();
  await expect(exportButton).toBeHidden();
  await expect(discardButton).toBeHidden();
  await expect(plaintextInput).toBeEnabled();
  await expect(acknowledgement).toBeEnabled();
  await expect(page.getByTestId('lite-export-checklist')).toContainText(
    'Authorized 1-of-1 key export cancelled',
  );
  await expect(page.getByTestId('operations-log')).toContainText(
    'Pending optional 1-of-1 key material was explicitly discarded',
  );

  await plaintextInput.setInputFiles({
    name: 'after-explicit-key-discard.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('next archive may start'),
  });
  await expect(createButton).toBeEnabled();
  expect(await page.locator('body').innerText()).not.toContain('pending-key-decision-private-name.txt');
});

test('missing exact key-decision controls suppress optional retention without stranding Lite custody', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'key-decision-control-private-name.txt',
    'key decision control replacement',
    { retainRawKeyBackup: true },
  );

  await page.evaluate(() => {
    for (const id of ['liteDownloadKeysBtn', 'liteDiscardKeysBtn']) {
      const original = document.getElementById(id);
      const replacement = original.cloneNode(true);
      original.replaceWith(replacement);
    }
  });

  const payloads = await downloadEveryLiteExportRow(page, 7);
  await reimportLiteArtifacts(page, payloads);
  await expectVerifiedLiteRows(page, 7);
  await expect(page.getByTestId('lite-export-checklist')).toContainText(
    'Authorized 1-of-1 key export cancelled',
  );
  await expect(page.locator('#keyStatus .status-text')).toContainText(
    'Fresh keys are generated per archive',
  );
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeHidden();
  await expect(page.getByTestId('operations-log')).toContainText(
    'Authorized optional key retention was suppressed because its exact bound decision controls were unavailable',
  );

  await page.locator('#liteFilesInput').setInputFiles({
    name: 'after-key-control-fail-closed.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('next threshold-only archive may start'),
  });
  await expect(page.locator('#liteCreateShardsBtn')).toBeEnabled();
  expect(await page.locator('body').innerText()).not.toContain('key-decision-control-private-name.txt');
});

test('active archive and retained-key custody block Lite Restore until explicit resolution', async ({ page }) => {
  test.setTimeout(240_000);
  await page.goto('/');

  const restoreTab = page.locator('#liteTabRestore');
  const protectTab = page.locator('#liteTabProtect');
  const forceRestoreHandler = async () => {
    await restoreTab.evaluate((tab) => {
      tab.disabled = false;
      tab.setAttribute('aria-disabled', 'false');
      tab.click();
    });
    await expect(restoreTab).toHaveAttribute('aria-selected', 'true');
    await page.locator('#liteRestoreBtn').evaluate((button) => {
      button.disabled = false;
      button.click();
    });
    await expect(page.getByTestId('operations-log')).toContainText(
      'Lite Restore was blocked because another workflow remains unresolved',
    );
  };

  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'active-custody-input.txt',
    'active archive custody',
  );
  await expect(restoreTab).toBeDisabled();
  await expect(restoreTab).toHaveAttribute('aria-disabled', 'true');
  await expect(protectTab).toHaveAttribute('aria-selected', 'true');

  await forceRestoreHandler();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(7);
  await protectTab.click();
  await page.getByTestId('lite-export-cancel').click();
  await expect(restoreTab).toBeEnabled();
  await expect(restoreTab).toHaveAttribute('aria-disabled', 'false');

  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'retained-custody-input.txt',
    'retained key custody',
    { retainRawKeyBackup: true },
  );
  const payloads = await downloadEveryLiteExportRow(page, 7);
  await reimportLiteArtifacts(page, payloads);
  await expectVerifiedLiteRows(page, 7);
  await expect(page.locator('#liteDownloadKeysBtn')).toBeVisible();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeVisible();
  await expect(restoreTab).toBeDisabled();
  await expect(restoreTab).toHaveAttribute('aria-disabled', 'true');

  await forceRestoreHandler();
  await expect(page.locator('#liteDownloadKeysBtn')).toBeVisible();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeVisible();
  await protectTab.click();
  await page.locator('#liteDiscardKeysBtn').click();
  await expect(restoreTab).toBeEnabled();
  await expect(restoreTab).toHaveAttribute('aria-disabled', 'false');
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeHidden();
});

test('partial archive cancellation warns and blocks publication after failed URL revocation', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'partial-archive-cancel-private-name.txt',
    'partial archive cancellation',
  );

  await page.evaluate(() => {
    const originalRevoke = URL.revokeObjectURL.bind(URL);
    let failuresRemaining = 2;
    window.__qvRevokeAttempts = 0;
    URL.revokeObjectURL = (objectUrl) => {
      window.__qvRevokeAttempts += 1;
      if (failuresRemaining > 0) {
        failuresRemaining -= 1;
        throw new Error('fault-injected URL revocation failure');
      }
      originalRevoke(objectUrl);
    };
  });

  const requestedArtifact = await downloadLiteExportRow(page, 0);
  await expect.poll(() => page.evaluate(() => window.__qvRevokeAttempts)).toBe(1);
  const unexpectedRetryDownloads = [];
  const onRetryDownload = (download) => unexpectedRetryDownloads.push(download);
  page.on('download', onRetryDownload);
  try {
    await page.getByTestId('lite-export-row-action-0').click();
    await page.waitForTimeout(150);
    expect(unexpectedRetryDownloads).toHaveLength(0);
  } finally {
    page.off('download', onRetryDownload);
  }
  // Once revocation throws, capability accounting is poisoned. A retry must be
  // rejected before another revocation attempt or download can occur.
  expect(await page.evaluate(() => window.__qvRevokeAttempts)).toBe(1);
  await expect(page.getByTestId('operations-log')).toContainText(
    'Artifact download request failed; retry the affected row',
  );
  await expect(page.locator('#liteExternalCopyWarningSummary')).toContainText(
    'No further Lite publication is allowed in this page',
  );
  await page.getByTestId('mode-toggle-control').click();
  await expect(page.getByTestId('mode-toggle')).not.toBeChecked();
  await expect(page.getByTestId('lite-export-session')).toBeVisible();
  await expect(page.getByTestId('lite-export-row-0')).toContainText(
    'Download requested; re-import not verified',
  );
  await expect(lastToast(page)).toContainText('before switching modes');
  await page.getByTestId('lite-export-cancel').click();
  await expect.poll(() => page.evaluate(() => window.__qvRevokeAttempts)).toBeGreaterThanOrEqual(2);
  await expect(page.getByTestId('operations-log')).toContainText(
    'requested downloads and any reported pending URL capabilities remain outside that proof',
  );
  await expect(page.getByTestId('operations-log')).toContainText(
    'a threshold set is a complete recovery root',
  );
  await expect(lastToast(page)).toContainText('outside page control');
  expect(await page.locator('body').innerText()).not.toContain(requestedArtifact.name);
  await expect(page.locator('#liteFilesInput')).toHaveValue('');
});

test('a Lite archive DOM handoff fault releases key ownership and permits a clean retry', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto('/');
  await page.locator('#liteFilesInput').setInputFiles({
    name: 'handoff-fault-private-name.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('handoff fault'),
  });
  await page.evaluate(() => {
    const originalCreateElement = document.createElement.bind(document);
    let failListItemOnce = true;
    window.__qvRestoreCreateElement = () => {
      document.createElement = originalCreateElement;
    };
    document.createElement = (tagName, options) => {
      if (failListItemOnce && String(tagName).toLowerCase() === 'li') {
        failListItemOnce = false;
        throw new Error('fault-injected export renderer failure');
      }
      return originalCreateElement(tagName, options);
    };
  });

  await page.locator('#liteCreateShardsBtn').click();
  await expect(page.getByTestId('operations-log')).toContainText(
    'Lite archive preparation failed; no artifact was published',
    { timeout: 60_000 },
  );
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(page.locator('#liteFilesInput')).toHaveValue('');

  await page.evaluate(() => window.__qvRestoreCreateElement());
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'handoff-retry-private-name.txt',
    'clean retry',
  );
  await page.getByTestId('lite-export-cancel').click();
  expect(await page.locator('body').innerText()).not.toContain('handoff-fault-private-name.txt');
});

test('missing bound export controls fail closed and exact-node restoration permits retry or discard', async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto('/');

  const createButton = page.locator('#liteCreateShardsBtn');
  await page.locator('#liteFilesInput').setInputFiles({
    name: 'control-preflight-input.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('control preflight'),
  });
  await detachExactNode(page, 'liteExportSessionPanel', '__qvDetachedExportPanel');
  await createButton.click();
  await expect(page.getByTestId('operations-log')).toContainText(
    'Lite archive creation could not start because required export controls are unavailable',
  );
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  await expect(createButton).toBeEnabled();
  await restoreExactNode(page, '__qvDetachedExportPanel');

  // The complete surface exists at preflight, then the exact bound file input
  // disappears while preparation is yielding. Handoff must discard ownership.
  await detachExactNodeAfterExportMutation(
    page,
    'liteExportReimportInput',
    '__qvDetachedReimportInput',
  );
  await createButton.click();
  await expect(page.getByTestId('operations-log')).toContainText(
    'Lite archive preparation failed; no artifact was published',
    { timeout: 60_000 },
  );
  await expect.poll(
    () => page.evaluate(() => Boolean(window.__qvDetachedReimportInput)),
  ).toBe(true);
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.locator('#liteFilesInput')).toHaveValue('');
  await restoreExactNode(page, '__qvDetachedReimportInput');

  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'control-handoff-retry.txt',
    'control handoff retry',
    { retainRawKeyBackup: true },
  );
  const payloads = await downloadEveryLiteExportRow(page, 7);
  await reimportLiteArtifacts(page, payloads);
  await expectVerifiedLiteRows(page, 7);
  await expect(page.locator('#liteDownloadKeysBtn')).toBeVisible();

  // A missing exact cancel control during key-session setup must return the
  // retained pair to lifecycle custody, never silently discard or supersede it.
  await detachExactNodeAfterExportMutation(
    page,
    'liteExportCancelBtn',
    '__qvDetachedExportCancel',
  );
  await page.locator('#liteDownloadKeysBtn').click();
  await expect(page.getByTestId('operations-log')).toContainText(
    'Optional key export setup failed; pending key material remains available',
  );
  await expect.poll(
    () => page.evaluate(() => Boolean(window.__qvDetachedExportCancel)),
  ).toBe(true);
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.locator('#liteDownloadKeysBtn')).toBeVisible();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeVisible();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Pending 1-of-1 key decision');
  await restoreExactNode(page, '__qvDetachedExportCancel');

  await page.locator('#liteDownloadKeysBtn').click();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(2);
  await page.getByTestId('lite-export-cancel').click();
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeHidden();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
});

test('switching modes clears an idle Lite plaintext FileList from the DOM', async ({ page }) => {
  await page.goto('/');
  const privateName = 'idle-mode-switch-private-name.txt';
  const input = page.locator('#liteFilesInput');
  await input.setInputFiles({
    name: privateName,
    mimeType: 'text/plain',
    buffer: Buffer.from('idle mode switch'),
  });
  await expect(input).not.toHaveValue('');
  await page.getByTestId('mode-toggle-control').click();
  await expect(page.getByTestId('mode-toggle')).toBeChecked();
  await expect(input).toHaveValue('');
  await expect(page.locator('#liteFilesList')).toBeHidden();
  expect(await page.locator('body').innerText()).not.toContain(privateName);
});

test('Lite export requires exact name length and digest and makes every failed row retryable', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'verification-dimensions-private-name.txt',
    'verify exact browser export evidence',
  );
  const payloads = await downloadEveryLiteExportRow(page, 7);
  const row = page.getByTestId('lite-export-row-0');
  let current = payloads[0];

  const floodingFiles = Array.from({ length: 65 }, (_, index) => ({
    name: `reimport-flood-${String(index).padStart(2, '0')}.bin`,
    mimeType: 'application/octet-stream',
    buffer: Buffer.from([index]),
  }));
  await reimportLiteArtifacts(page, floodingFiles);
  await expectVerifiedLiteRows(page, 0);
  await expect(page.getByTestId('operations-log')).toContainText(
    'Artifact re-import selection exceeded the fixed verification profile',
  );

  await reimportLiteArtifacts(page, [{
    ...current,
    name: `wrong-${current.name}`,
  }]);
  await expect(row).toContainText('Download requested; re-import not verified');
  await expect(page.getByTestId('lite-export-row-action-0')).toHaveText('Retry');
  current = await downloadLiteExportRow(page, 0);

  await reimportLiteArtifacts(page, [{
    ...current,
    buffer: Buffer.concat([current.buffer, Buffer.from([0])]),
  }]);
  await expect(row).toContainText('Verification failed; retry required');
  current = await downloadLiteExportRow(page, 0);

  const corrupted = Buffer.from(current.buffer);
  corrupted[0] ^= 1;
  await reimportLiteArtifacts(page, [{ ...current, buffer: corrupted }]);
  await expect(row).toContainText('Verification failed; retry required');
  current = await downloadLiteExportRow(page, 0);

  await reimportLiteArtifacts(page, [current]);
  await expect(row).toContainText('Exact name, size, and SHA3-512 digest verified');
  await reimportLiteArtifacts(page, payloads.slice(1));
  await expectVerifiedLiteRows(page, 7);
  await expect(page.getByTestId('lite-export-checklist')).toBeVisible();
  await expect(page.getByTestId('operations-log')).toContainText('Artifact re-import verification failed');

  const bodyText = await page.locator('body').innerText();
  for (const payload of payloads) {
    expect(bodyText).not.toContain(payload.name);
  }
  expect(bodyText).not.toContain('verification-dimensions-private-name.txt');
});

test('Lite re-import hashing is single-flight and cancellation aborts before new work', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'reimport-concurrency-private-name.txt',
    'single flight re-import hashing',
  );
  const payload = await downloadLiteExportRow(page, 0);

  await page.evaluate(() => {
    const originalStream = Blob.prototype.stream;
    Blob.prototype.stream = function delayedBlobStream() {
      const upstream = originalStream.call(this).getReader();
      let delayed = false;
      let cancelled = false;
      return new ReadableStream({
        async pull(controller) {
          if (!delayed) {
            delayed = true;
            await new Promise((resolve) => setTimeout(resolve, 1_000));
          }
          if (cancelled) return;
          const result = await upstream.read();
          if (cancelled) return;
          if (result.done) controller.close();
          else controller.enqueue(result.value);
        },
        cancel(reason) {
          cancelled = true;
          return upstream.cancel(reason);
        },
      });
    };
  });

  await reimportLiteArtifacts(page, [payload]);
  await expect(page.locator('#liteExportReimportBtn')).toBeDisabled();
  await page.locator('#liteExportReimportInput').evaluate((input, file) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([Uint8Array.from(file.bytes)], file.name, {
      type: file.mimeType,
    }));
    input.files = transfer.files;
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }, {
    name: payload.name,
    mimeType: payload.mimeType,
    bytes: [...payload.buffer],
  });
  await expect(page.getByTestId('operations-log')).toContainText(
    'Artifact re-import verification is already active',
  );
  await expect(lastToast(page)).toContainText('active artifact verification');

  await page.getByTestId('lite-export-cancel').click();
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.locator('#liteFilesInput')).toBeEnabled();
  await expect(page.getByTestId('operations-log')).toContainText(
    'requested downloads and any reported pending URL capabilities remain outside that proof',
  );
  expect(await page.locator('body').innerText()).not.toContain(payload.name);
  expect(await page.locator('body').innerText()).not.toContain('reimport-concurrency-private-name.txt');
});

test('cancelling after a private-key request preserves an external-copy warning', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'private-key-cancel-warning-source.txt',
    'private key cancellation warning',
    { retainRawKeyBackup: true },
  );
  const archivePayloads = await downloadEveryLiteExportRow(page, 7);
  await reimportLiteArtifacts(page, archivePayloads);
  await expectVerifiedLiteRows(page, 7);

  const acknowledgement = page.getByTestId('lite-raw-key-backup-ack');
  await expect(acknowledgement).toBeDisabled();
  await expect(acknowledgement).not.toBeChecked();
  await page.locator('#liteDownloadKeysBtn').click();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(2);
  await expect(acknowledgement).toBeDisabled();
  await expect(page.getByTestId('lite-export-row-0')).toContainText('Private-key artifact');
  await expect(page.getByTestId('lite-export-cancel')).toHaveText(
    'Cancel & discard pending 1-of-1 key',
  );

  const privateKeyPayload = await downloadLiteExportRow(page, 0);
  await page.getByTestId('mode-toggle-control').click();
  await expect(page.getByTestId('mode-toggle')).not.toBeChecked();
  await expect(page.getByTestId('lite-export-session')).toBeVisible();
  await expect(page.getByTestId('lite-export-row-0')).toContainText(
    'Download requested; re-import not verified',
  );
  await expect(lastToast(page)).toContainText('before switching modes');
  await page.getByTestId('lite-export-cancel').click();
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(acknowledgement).toBeEnabled();
  await expect(acknowledgement).not.toBeChecked();

  const checklist = page.getByTestId('lite-export-checklist');
  await expect(checklist).toContainText('external private-key copy may exist');
  await expect(checklist).toContainText('browser cannot delete requested downloads');
  await expect(checklist).toContainText('securely delete');
  await expect(checklist).not.toContainText('Threshold-only recovery preserved');
  await expect(page.getByTestId('operations-log')).toContainText('requires operator-controlled secure deletion');
  const bodyText = await page.locator('body').innerText();
  expect(bodyText).not.toContain(privateKeyPayload.name);
  expect(bodyText).not.toContain('private-key-cancel-warning-source.txt');
});

test('persisted pagehide ends archive export capability but preserves the generic download hazard', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'pagehide-archive-input.txt',
    'pagehide archive input',
  );
  const payload = await downloadLiteExportRow(page, 0);
  const warning = page.getByTestId('lite-external-copy-warning');
  await expect(warning).toBeVisible();
  await expect(page.locator('#liteExternalCopyWarningSummary')).toHaveText(
    ARCHIVE_EXTERNAL_COPY_HAZARD,
  );

  await dispatchPersistedPageTransition(page, 'pagehide');
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(0);
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  await expect(page.locator('#liteTabRestore')).toBeEnabled();

  await dispatchPersistedPageTransition(page, 'pageshow');
  await expect(warning).toBeVisible();
  await expect(page.locator('#liteExternalCopyWarningSummary')).toHaveText(
    ARCHIVE_EXTERNAL_COPY_HAZARD,
  );
  await expect(page.getByTestId('lite-export-session')).toBeHidden();

  // Re-importing a former download after the wipe cannot resurrect the ended
  // controller or its operation-key capability.
  await page.locator('#liteExportReimportInput').setInputFiles(payload);
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(0);
  await expect(page.locator('#liteExternalCopyWarningSummary')).toHaveText(
    ARCHIVE_EXTERNAL_COPY_HAZARD,
  );
});

test('persisted pagehide ends private-key export capability without clearing either hazard fact', async ({ page }) => {
  test.setTimeout(240_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'pagehide-key-input.txt',
    'pagehide private key input',
    { retainRawKeyBackup: true },
  );
  const archivePayloads = await downloadEveryLiteExportRow(page, 7);
  await reimportLiteArtifacts(page, archivePayloads);
  await expectVerifiedLiteRows(page, 7);
  await page.locator('#liteDownloadKeysBtn').click();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(2);
  await downloadLiteExportRow(page, 0);

  const expectedWarning = `${ARCHIVE_EXTERNAL_COPY_HAZARD} ${PRIVATE_KEY_EXTERNAL_COPY_HAZARD}`;
  const warning = page.getByTestId('lite-external-copy-warning');
  await expect(warning).toBeVisible();
  await expect(page.locator('#liteExternalCopyWarningSummary')).toHaveText(expectedWarning);

  await dispatchPersistedPageTransition(page, 'pagehide');
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(0);
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeHidden();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  await expect(page.locator('#liteTabRestore')).toBeEnabled();

  await dispatchPersistedPageTransition(page, 'pageshow');
  await expect(warning).toBeVisible();
  await expect(page.locator('#liteExternalCopyWarningSummary')).toHaveText(expectedWarning);
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeHidden();
});

test('DOM faults cannot prevent archive settlement or strand optional key-export ownership', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'settlement-fault-private-name.txt',
    'settlement and key handoff fault',
    { retainRawKeyBackup: true },
  );
  const payloads = await downloadEveryLiteExportRow(page, 7);
  await reimportLiteArtifacts(page, payloads.slice(0, -1));
  await expectVerifiedLiteRows(page, 6);

  const injectOneListItemFailure = async () => {
    await page.evaluate(() => {
      const originalCreateElement = document.createElement.bind(document);
      let failOnce = true;
      window.__qvRestoreCreateElementAfterFault = () => {
        document.createElement = originalCreateElement;
      };
      document.createElement = (tagName, options) => {
        if (failOnce && String(tagName).toLowerCase() === 'li') {
          failOnce = false;
          throw new Error('fault-injected completion renderer failure');
        }
        return originalCreateElement(tagName, options);
      };
    });
  };

  // The first fault occurs while rendering the completion checklist. Security
  // settlement must already have happened, so the acknowledged key is offered.
  await injectOneListItemFailure();
  await reimportLiteArtifacts(page, payloads.slice(-1));
  await expect(page.locator('#liteDownloadKeysBtn')).toBeVisible();
  await expect(page.getByTestId('lite-raw-key-backup-ack')).toBeDisabled();
  await page.evaluate(() => window.__qvRestoreCreateElementAfterFault());

  // The second fault occurs while rendering the two-row key session. Starting
  // export is not a discard decision, so setup failure must return ownership.
  await injectOneListItemFailure();
  await page.locator('#liteDownloadKeysBtn').click();
  await expect(page.getByTestId('operations-log')).toContainText(
    'Optional key export setup failed; pending key material remains available',
  );
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.locator('#liteDownloadKeysBtn')).toBeVisible();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeVisible();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Pending 1-of-1 key decision');
  await expect(lastToast(page)).toContainText('pending key was preserved');
  await page.evaluate(() => window.__qvRestoreCreateElementAfterFault());

  // A clean retry still owns the same pending decision; explicit cancellation
  // then performs the destructive transition named by the button.
  await page.locator('#liteDownloadKeysBtn').click();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(2);
  await page.getByTestId('lite-export-cancel').click();
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeHidden();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  expect(await page.locator('body').innerText()).not.toContain('settlement-fault-private-name.txt');
});

test('Lite publication requires the exact visible warning surface and detached anchors never enter the DOM', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'warning-surface-private-name.txt',
    'warning surface publication gate',
  );

  await page.evaluate(() => {
    window.__qvConnectedDownloadAnchors = [];
    window.__qvDownloadAnchorObserver = new MutationObserver((records) => {
      for (const record of records) {
        for (const added of record.addedNodes) {
          if (!(added instanceof Element)) continue;
          const anchors = added.matches('a')
            ? [added]
            : [...added.querySelectorAll('a')];
          for (const anchor of anchors) {
            if (anchor.hasAttribute('download') || String(anchor.href || '').startsWith('blob:')) {
              window.__qvConnectedDownloadAnchors.push({
                download: anchor.getAttribute('download'),
                href: anchor.getAttribute('href'),
              });
            }
          }
        }
      }
    });
    window.__qvDownloadAnchorObserver.observe(document.documentElement, {
      childList: true,
      subtree: true,
    });

    const summary = document.getElementById('liteExternalCopyWarningSummary');
    const marker = document.createComment('qv-test-warning-summary');
    summary.parentNode.insertBefore(marker, summary);
    summary.remove();
    const replacement = document.createElement('p');
    replacement.id = 'liteExternalCopyWarningSummary';
    marker.parentNode.insertBefore(replacement, marker.nextSibling);
    window.__qvWarningSummaryFixture = { marker, summary, replacement };
  });

  const downloads = [];
  const onDownload = (download) => downloads.push(download);
  page.on('download', onDownload);
  try {
    const action = page.getByTestId('lite-export-row-action-0');
    await action.click();
    await page.waitForTimeout(150);
    expect(downloads).toHaveLength(0);
    await expect(action).toHaveText('Download');
    await expect(page.getByTestId('operations-log')).toContainText(
      'Artifact download request failed; retry the affected row',
    );

    await page.evaluate(() => {
      const { marker, summary, replacement } = window.__qvWarningSummaryFixture;
      replacement.remove();
      marker.replaceWith(summary);
      summary.hidden = true;
    });
    await action.click();
    await page.waitForTimeout(150);
    expect(downloads).toHaveLength(0);
    await expect(action).toHaveText('Download');

    await page.evaluate(() => {
      window.__qvWarningSummaryFixture.summary.hidden = false;
      window.__qvWarningSummaryFixture.summary.style.visibility = 'hidden';
    });
    await action.click();
    await page.waitForTimeout(150);
    expect(downloads).toHaveLength(0);
    await expect(action).toHaveText('Download');

    await page.evaluate(() => {
      const summary = window.__qvWarningSummaryFixture.summary;
      summary.style.visibility = '';
      summary.parentElement.style.opacity = '0';
    });
    await action.click();
    await page.waitForTimeout(150);
    expect(downloads).toHaveLength(0);
    await expect(action).toHaveText('Download');

    await page.evaluate(() => {
      window.__qvWarningSummaryFixture.summary.parentElement.style.opacity = '';
      document.getElementById('liteExportCancelBtn').style.display = 'none';
    });
    await action.click();
    await page.waitForTimeout(150);
    expect(downloads).toHaveLength(0);
    await expect(action).toHaveText('Download');

    await page.evaluate(() => {
      document.getElementById('liteExportCancelBtn').style.display = '';
      document.getElementById('liteExportReimportBtn').style.display = 'none';
    });
    await action.click();
    await page.waitForTimeout(150);
    expect(downloads).toHaveLength(0);
    await expect(action).toHaveText('Download');

    await page.evaluate(() => {
      document.getElementById('liteExportReimportBtn').style.display = '';
    });
    const payload = await downloadLiteExportRow(page, 0);
    expect(payload.name).toMatch(/\.qcont$/i);
    await expect.poll(() => page.evaluate(
      () => window.__qvConnectedDownloadAnchors.length,
    )).toBe(0);
    expect(await page.locator('body').innerText()).not.toContain(payload.name);
  } finally {
    page.off('download', onDownload);
    await page.evaluate(() => window.__qvDownloadAnchorObserver?.disconnect());
  }
});

test('composed object-URL registration and revocation faults poison Lite publication retry', async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto('/');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'object-url-accounting-private-name.txt',
    'object URL accounting fail closed',
  );

  await page.evaluate(() => {
    const originalSet = Map.prototype.set;
    const originalRevoke = URL.revokeObjectURL;
    window.__qvRestoreObjectUrlFaults = () => {
      Map.prototype.set = originalSet;
      URL.revokeObjectURL = originalRevoke;
    };
    Map.prototype.set = function faultObjectUrlRegistration(key, value) {
      if (typeof key === 'string' && key.startsWith('blob:') && typeof value === 'number') {
        throw new Error('fault-injected object URL registration failure');
      }
      return originalSet.call(this, key, value);
    };
    URL.revokeObjectURL = () => {
      throw new Error('fault-injected object URL revocation failure');
    };
  });

  const downloads = [];
  const onDownload = (download) => downloads.push(download);
  page.on('download', onDownload);
  try {
    const action = page.getByTestId('lite-export-row-action-0');
    await action.click();
    await page.waitForTimeout(150);
    expect(downloads).toHaveLength(0);
    await expect(action).toHaveText('Retry');
    await page.evaluate(() => window.__qvRestoreObjectUrlFaults());
    await expect(page.locator('#liteExternalCopyWarningSummary')).toContainText(
      'Browser object-URL cleanup or per-row capability accounting failed closed',
    );

    // Restoring the faulted adapters does not restore trust in an unaccounted
    // capability. The document remains poisoned until it is closed.
    await action.click();
    await page.waitForTimeout(150);
    expect(downloads).toHaveLength(0);
    await expect(action).toHaveText('Retry');
    await expect(page.getByTestId('operations-log')).toContainText(
      'Artifact download request failed; retry the affected row',
    );
  } finally {
    page.off('download', onDownload);
    await page.evaluate(() => window.__qvRestoreObjectUrlFaults?.());
  }
});

test('synchronous pagehide during final archive and key renders cannot resurrect export authority', async ({ page }) => {
  test.setTimeout(240_000);
  await page.goto('/');

  const installFinalRenderBoundary = async () => {
    await page.evaluate(() => {
      const originalAppendChild = Node.prototype.appendChild;
      Node.prototype.appendChild = function dispatchPagehideOnFinalExportRow(child) {
        if (
          this instanceof HTMLElement &&
          this.id === 'liteExportSessionRows' &&
          child instanceof HTMLLIElement
        ) {
          Node.prototype.appendChild = originalAppendChild;
          window.__qvFinalRenderPagehideCount =
            Number(window.__qvFinalRenderPagehideCount || 0) + 1;
          window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
        }
        return originalAppendChild.call(this, child);
      };
    });
  };

  await page.locator('#liteFilesInput').setInputFiles({
    name: 'archive-final-render-private-name.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('archive final render boundary'),
  });
  await installFinalRenderBoundary();
  await page.locator('#liteCreateShardsBtn').click();
  await expect.poll(() => page.evaluate(
    () => Number(window.__qvFinalRenderPagehideCount || 0),
  ), { timeout: 60_000 }).toBe(1);
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(0);
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  await expect(page.locator('#liteTabRestore')).toBeEnabled();

  await dispatchPersistedPageTransition(page, 'pageshow');
  await beginLiteArchiveWithoutAutomaticDownloads(
    page,
    'key-final-render-private-name.txt',
    'key final render boundary',
    { retainRawKeyBackup: true },
  );
  const archivePayloads = await downloadEveryLiteExportRow(page, 7);
  await reimportLiteArtifacts(page, archivePayloads);
  await expectVerifiedLiteRows(page, 7);
  await installFinalRenderBoundary();
  await page.locator('#liteDownloadKeysBtn').click();
  await expect.poll(() => page.evaluate(
    () => Number(window.__qvFinalRenderPagehideCount || 0),
  ), { timeout: 60_000 }).toBe(2);
  await expect(page.getByTestId('lite-export-session')).toBeHidden();
  await expect(page.getByTestId('lite-export-session-rows').locator('li')).toHaveCount(0);
  await expect(page.locator('#liteDownloadKeysBtn')).toBeHidden();
  await expect(page.locator('#liteDiscardKeysBtn')).toBeHidden();
  await expect(page.locator('#keyStatus .status-text')).toContainText('Fresh keys are generated per archive');
  await expect(page.locator('#liteTabRestore')).toBeEnabled();
});

test('session wipe clears exact and same-ID Lite file inputs through captured native accessors', async ({ page }) => {
  await page.goto('/');
  await page.locator('#liteFilesInput').setInputFiles({
    name: 'native-plaintext-clear-private-name.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('native plaintext clear'),
  });
  await page.locator('#liteShardsInput').setInputFiles(fixtures.strongPolicySatisfiedFiles);

  await page.evaluate(() => {
    const valueDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    const filesDescriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'files');
    if (!valueDescriptor?.get || !filesDescriptor?.get) {
      throw new Error('native input descriptors unavailable');
    }
    const installOwnValueFault = (input, mode) => {
      Object.defineProperty(input, 'value', {
        configurable: true,
        get() { return valueDescriptor.get.call(this); },
        set() {
          if (mode === 'throw') throw new Error('fault-injected input value setter');
          // Deliberate no-op.
        },
      });
    };
    const detachWithReplacement = (id, mode) => {
      const exact = document.getElementById(id);
      const marker = document.createComment(`qv-test-${id}`);
      exact.parentNode.insertBefore(marker, exact);
      exact.remove();
      installOwnValueFault(exact, mode);

      const replacement = document.createElement('input');
      replacement.type = 'file';
      replacement.id = id;
      replacement.multiple = true;
      const transfer = new DataTransfer();
      transfer.items.add(new File([new Uint8Array([1, 2, 3])], `${id}-replacement.bin`));
      replacement.files = transfer.files;
      installOwnValueFault(replacement, mode === 'throw' ? 'noop' : 'throw');
      marker.parentNode.insertBefore(replacement, marker.nextSibling);
      return { exact, replacement };
    };
    window.__qvNativeClearInputs = {
      plaintext: detachWithReplacement('liteFilesInput', 'throw'),
      restore: detachWithReplacement('liteShardsInput', 'noop'),
      filesGetter: filesDescriptor.get,
    };
  });

  await dispatchPersistedPageTransition(page, 'pagehide');
  const inputState = await page.evaluate(() => {
    const { plaintext, restore, filesGetter } = window.__qvNativeClearInputs;
    const length = (input) => Number(filesGetter.call(input)?.length || 0);
    return {
      plaintextExact: length(plaintext.exact),
      plaintextReplacement: length(plaintext.replacement),
      restoreExact: length(restore.exact),
      restoreReplacement: length(restore.replacement),
      plaintextExactConnected: plaintext.exact.isConnected,
      restoreExactConnected: restore.exact.isConnected,
    };
  });
  expect(inputState).toEqual({
    plaintextExact: 0,
    plaintextReplacement: 0,
    restoreExact: 0,
    restoreReplacement: 0,
    plaintextExactConnected: false,
    restoreExactConnected: false,
  });
  await expect(page.locator('#shardsStatusText')).toHaveText('No restore inputs selected');
});
