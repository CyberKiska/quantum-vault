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
  shortenHashForUi,
  test,
  wipeRestoreResult,
  zeroizeParsedLifecycleShard,
} from './support/phase1-ui-support.mjs';

let fixtures;

test.beforeAll(async () => {
  fixtures = await getBrowserFixtureSet();
});

test('artifact intake table explains accepted ignored unsupported and wrong-target artifacts', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.strongPolicySatisfiedCompleteOtsFiles);
  const restoreIntake = page.getByTestId('restore-artifact-intake');
  await expect(restoreIntake).toContainText('QVqcont-7', { timeout: 15_000 });
  await openArchiveReviewHub(page, 'restore');

  await expect(restoreIntake).toBeVisible();
  await expect(restoreIntake).toContainText('QVqcont-7 shard');
  await expect(restoreIntake).toContainText('archive-approval signature');
  await expect(restoreIntake).toContainText('PQ signer key');
  await expect(restoreIntake).toContainText('OTS proof');
  await openArchiveReviewHub(page, 'restore');
  await expect(restoreIntake.locator('[data-artifact-status="accepted"]').first()).toBeVisible();
  await expect(restoreIntake.locator('[data-artifact-status="pending"]').first()).toBeVisible();
  await restoreIntake.locator('.artifact-row-details').first().locator('summary').click();
  const expandedDigestValue = restoreIntake.locator('.artifact-detail-value').first();
  await expect(expandedDigestValue).toBeVisible();
  await expect.poll(async () => expandedDigestValue.evaluate((element) => element.getBoundingClientRect().width)).toBeGreaterThan(300);

  await page.getByTestId('restore-input').setInputFiles(fixtures.legacyManifestFiles);
  await expect(restoreIntake).toContainText('unsupported', { timeout: 15_000 });
  await openArchiveReviewHub(page, 'restore');
  await expect(restoreIntake.locator('[data-artifact-status="ignored"]').first()).toBeVisible();

  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-input').setInputFiles(fixtures.legacyManifestFiles);
  await openArchiveReviewHub(page, 'attach');
  const attachIntake = page.getByTestId('attach-artifact-intake');
  await expect(attachIntake).toBeVisible();
  await expect(attachIntake.locator('[data-artifact-status="unsupported"]').first()).toBeVisible();
  await expect(attachIntake).toContainText('Remove legacy manifest-side files');

  await page.getByTestId('attach-input').setInputFiles(fixtures.attachWrongOtsFiles);
  const attachButton = page.getByTestId('attach-button');
  await expect(attachButton).toBeEnabled();
  await attachButton.click();
  await expect(attachIntake.locator('[data-artifact-kind="ots-proof"][data-artifact-status="wrong target"]')).toBeVisible();
  await expect(attachIntake).toContainText('Load the detached signature this OTS proof stamps');

  await openProTab(page, 'tab-review');
  await page.getByTestId('review-input').setInputFiles(fixtures.strongPolicySatisfiedCompleteOtsFiles);
  const reviewIntake = page.getByTestId('review-artifact-intake');
  await expect(reviewIntake).toContainText('QVqcont-7', { timeout: 15_000 });
  await openArchiveReviewHub(page, 'review');
  await expect(reviewIntake).toBeVisible();
  await expect(reviewIntake).toContainText('QVqcont-7 shard');
  await expect(reviewIntake).toContainText('archive-approval signature');
  const reviewInspector = page.getByTestId('review-archive-inspector');
  await expect(reviewInspector).toBeVisible();
  await expect(reviewInspector).toContainText('Lifecycle timeline');
  await expect(reviewInspector).toContainText('Evidence present in bundle (counts)');
  await expect(page.getByTestId('pro-workflow-active')).toContainText('Review');
  await expect(page.getByTestId('pro-workflow-evidence')).toContainText('review files');
});

test('distribution build exports successor shards and the generated shards restore under integrity-only policy', async ({ page }) => {
  await openProMode(page);
  await page.locator('#proTabDistribution').click();

  await page.locator('#qencForQcontInput').setInputFiles(fixtures.buildFlowFiles[0]);
  await page.locator('#privKeyForQcontInput').setInputFiles(fixtures.buildFlowFiles[1]);
  await page.locator('#proAuthPolicy').selectOption('integrity-only');

  const buildButton = page.locator('#buildQcontBtn');
  await expect(buildButton).toBeEnabled();
  await expect(page.getByTestId('split-readiness-text')).toContainText('Ready to build successor shards');
  await expect(page.getByTestId('split-prerequisites')).toContainText('Encrypted .qenc selected');
  await expect(page.getByTestId('split-prerequisites')).toContainText('Private .qkey artifact selected');

  const downloads = [];
  page.on('download', (download) => {
    downloads.push(download);
  });

  await Promise.all([
    page.waitForEvent('download'),
    buildButton.click(),
  ]);
  await expect(page.getByTestId('operations-log')).toContainText('.qcont shards built');
  await expect.poll(() => downloads.length, { timeout: 10_000 }).toBe(8);

  const exported = await Promise.all(downloads.map((download) => payloadFromDownload(download)));
  const exportedNames = exported.map((item) => item.name).sort();
  expect(exportedNames.filter((name) => /\.qcont$/i.test(name))).toHaveLength(5);
  expect(exportedNames.some((name) => /\.archive-state\.json$/i.test(name))).toBe(true);
  expect(exportedNames.some((name) => /\.cohort-binding\.json$/i.test(name))).toBe(true);
  expect(exportedNames.some((name) => /\.lifecycle-bundle\.json$/i.test(name))).toBe(true);

  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(exported.filter((item) => /\.qcont$/i.test(item.name)));

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeEnabled();
  const preflight = page.getByTestId('restore-preflight');
  await expect(preflight).toContainText('Restore decision');
  await expect(
    preflight.evaluate((el) => {
      const intake = document.getElementById('restoreArtifactIntake');
      if (!el || !intake) return false;
      return (el.compareDocumentPosition(intake) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
    })
  ).resolves.toBe(true);
  await expect(preflight).toContainText('Plaintext release: allowed by integrity-only policy');
  await evaluateAndReleaseRestore(page, 'Plaintext release: allowed by integrity-only policy');

  const restoreResult = page.getByTestId('restore-result');
  await expect(restoreResult).toBeVisible();
  await expect(restoreResult).toHaveClass(/warn/);
  await expect(restoreResult).toContainText('Plaintext released under integrity-only policy');
  await expect(restoreResult).toContainText('Allowed by integrity-only policy');
  await expect(restoreResult).toContainText('Archive policy satisfied');
  await expect(restoreResult).toContainText('No cryptographically verified archive-approval signature over archive-state');
});

test('pro split readiness blocks missing qenc and missing private key', async ({ page }) => {
  await openProMode(page);
  await page.locator('#proTabDistribution').click();

  await expect(page.locator('#buildQcontBtn')).toBeDisabled();
  await expect(page.getByTestId('split-readiness-text')).toContainText('Split is blocked');
  await expect(page.getByTestId('split-prerequisites')).toContainText('Select the encrypted .qenc container to split');
  await expect(page.getByTestId('split-prerequisites')).toContainText('Select a private .qkey artifact (3168 B)');

  await page.locator('#buildQcontBtn').evaluate((button) => { button.disabled = false; });
  await page.locator('#buildQcontBtn').click();
  await expect(page.getByTestId('split-inline-error')).toBeVisible();
  await expect(page.getByTestId('split-inline-error')).toContainText('Split blocked');
  await expect(page.getByTestId('split-inline-error')).toContainText('Select the encrypted .qenc container to split');
});

test('pro split readiness blocks invalid private key size', async ({ page }) => {
  await openProMode(page);
  await page.locator('#proTabDistribution').click();

  await page.locator('#qencForQcontInput').setInputFiles(fixtures.buildFlowFiles[0]);
  await page.locator('#privKeyForQcontInput').setInputFiles({
    name: 'wrong-size.private.qkey',
    mimeType: 'application/octet-stream',
    buffer: Buffer.alloc(32),
  });

  await expect(page.locator('#buildQcontBtn')).toBeDisabled();
  await expect(page.getByTestId('split-prerequisites')).toContainText('Private .qkey artifact must be exactly 3168 bytes');
});

test('pro split readiness blocks invalid shard geometry', async ({ page }) => {
  await openProMode(page);
  await page.locator('#proTabDistribution').click();

  await page.locator('#qencForQcontInput').setInputFiles(fixtures.buildFlowFiles[0]);
  await page.locator('#privKeyForQcontInput').setInputFiles(fixtures.buildFlowFiles[1]);
  await page.locator('#rsN').fill('4');

  await expect(page.locator('#buildQcontBtn')).toBeDisabled();
  await expect(page.getByTestId('split-prerequisites')).toContainText('Shard geometry invalid');
  await expect(page.getByTestId('split-prerequisites')).toContainText('n must be at least 5');
});

test('strong-PQ restore blocks the CTA without detached archive approval', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.strongPolicyFailFiles);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeDisabled();
  await expect(restoreButton).toHaveText('Add Archive-Approval Evidence');

  const preflight = page.getByTestId('restore-preflight');
  await expect(preflight).toContainText('Restore decision');
  await expect(
    preflight.evaluate((el) => {
      const intake = document.getElementById('restoreArtifactIntake');
      if (!el || !intake) return false;
      return (el.compareDocumentPosition(intake) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
    })
  ).resolves.toBe(true);
  await expect(preflight).toContainText('Plaintext release: blocked');
  await expect(preflight).toContainText('before reconstruction');
  await expect(page.getByTestId('restore-inline-error')).toBeHidden();
  await expect(page.getByTestId('restore-result')).toBeHidden();
});

test('lite restore policy blocker disables the CTA before evaluation', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('script[type="module"][src*="assets/main.js"]')).toHaveAttribute('integrity', /.+/);
  await page.locator('#liteTabRestore').click();
  await page.locator('#liteShardsInput').setInputFiles(fixtures.strongPolicyFailFiles);

  const restoreButton = page.locator('#liteRestoreBtn');
  await expect(restoreButton).toBeDisabled();
  await expect(restoreButton).toHaveText('Add Archive-Approval Evidence');
  const litePreflight = page.getByTestId('lite-restore-preflight');
  await expect(litePreflight).toContainText('Restore decision');
  await expect(
    litePreflight.evaluate((el) => {
      const intake = document.getElementById('liteRestoreArtifactIntake');
      if (!el || !intake) return false;
      return (el.compareDocumentPosition(intake) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
    })
  ).resolves.toBe(true);
  await expect(litePreflight).toContainText('Required archive-approval signature evidence');
  await expect(page.getByTestId('lite-restore-inline-error')).toBeHidden();
});

test('delayed Lite Restore blocks competing workflows and pagehide prevents late plaintext output', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await page.locator('#liteTabRestore').click();
  await page.locator('#liteShardsInput').setInputFiles(fixtures.strongPolicySatisfiedFiles);
  const restoreButton = page.locator('#liteRestoreBtn');
  await expect(restoreButton).toBeEnabled({ timeout: 30_000 });

  await page.evaluate(() => {
    const originalArrayBuffer = Blob.prototype.arrayBuffer;
    let releaseRead;
    const readGate = new Promise((resolve) => { releaseRead = resolve; });
    window.__qvDelayedRestoreReadStarted = false;
    window.__qvReleaseDelayedRestoreRead = () => releaseRead();
    Blob.prototype.arrayBuffer = async function delayedRestoreArrayBuffer() {
      window.__qvDelayedRestoreReadStarted = true;
      await readGate;
      return originalArrayBuffer.call(this);
    };
  });

  const downloads = [];
  const onDownload = (download) => downloads.push(download);
  page.on('download', onDownload);
  try {
    await restoreButton.click();
    await expect.poll(
      () => page.evaluate(() => window.__qvDelayedRestoreReadStarted),
    ).toBe(true);

    const protectTab = page.locator('#liteTabProtect');
    await expect(protectTab).toBeDisabled();
    await expect(protectTab).toHaveAttribute('aria-disabled', 'true');
    await expect(page.locator('#liteCreateShardsBtn')).toBeDisabled();
    await expect(page.locator('#liteFilesInput')).toBeDisabled();

    await page.getByTestId('mode-toggle-control').click();
    await expect(page.getByTestId('mode-toggle')).not.toBeChecked();
    await expect(lastToast(page)).toContainText('active Lite Restore');

    // Disabled navigation and CTAs are presentation boundaries. Force both
    // handlers and prove the active restore token still blocks a new create.
    await protectTab.evaluate((tab) => {
      tab.disabled = false;
      tab.setAttribute('aria-disabled', 'false');
      tab.click();
    });
    await page.locator('#liteCreateShardsBtn').evaluate((button) => {
      button.disabled = false;
      button.click();
    });
    await expect(lastToast(page)).toContainText('active Lite Restore');
    await expect(page.getByTestId('lite-export-session')).toBeHidden();
    expect(downloads).toHaveLength(0);

    await dispatchPersistedPageTransition(page, 'pagehide');
    await page.getByTestId('mode-toggle-control').click();
    await expect(page.getByTestId('mode-toggle')).not.toBeChecked();
    await expect(lastToast(page)).toContainText('cancelled Lite Restore work to settle');
    expect(downloads).toHaveLength(0);

    await page.evaluate(() => window.__qvReleaseDelayedRestoreRead());
    await expect(page.getByTestId('operations-log')).toContainText(
      'Lite Restore was cancelled; no new plaintext output was released after cancellation',
    );
    await expect(page.locator('#liteTabProtect')).toBeEnabled();
    await page.waitForTimeout(250);
    expect(downloads).toHaveLength(0);
    await expect(page.locator('#liteRestoreResult')).toBeHidden();
    await expect(page.getByTestId('lite-export-session')).toBeHidden();
  } finally {
    page.off('download', onDownload);
  }
});

test('strong-PQ restore succeeds with valid qsig and matching pqpk pin', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.strongPolicySatisfiedFiles);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeEnabled();

  const preflight = page.getByTestId('restore-preflight');
  await expect(preflight).toContainText('Restore decision');
  await expect(
    preflight.evaluate((el) => {
      const intake = document.getElementById('restoreArtifactIntake');
      if (!el || !intake) return false;
      return (el.compareDocumentPosition(intake) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
    })
  ).resolves.toBe(true);
  await expect(preflight).toContainText('Plaintext release: blocked');
  await evaluateAndReleaseRestore(page, 'Plaintext release: allowed by strong PQ archive-approval policy');

  const restoreResult = page.getByTestId('restore-result');
  await expect(restoreResult).toBeVisible();
  await expect(restoreResult).toContainText('Plaintext released under strong PQ archive-approval policy');
  await expect(restoreResult).toContainText('Strong PQ archive-approval signature verified');
  await expect(restoreResult).toContainText('Archive-approval signer pin');
  await expect(restoreResult).toContainText('Signer pinned by external user input');
  await expect(restoreResult).toContainText('User-entered signer pin matched');
  await expect(restoreResult).toContainText('Archive policy satisfied');
});

test('pro restore release clears evaluated outputs and requires re-evaluation before another release', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.strongPolicySatisfiedFiles);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeEnabled();
  await restoreButton.click();

  const releaseButton = page.getByTestId('release-button');
  await expect(releaseButton).toBeVisible();
  await expect(releaseButton).toBeEnabled();

  const downloads = [];
  page.on('download', (download) => {
    downloads.push(download);
  });

  await Promise.all([
    page.waitForEvent('download'),
    releaseButton.click(),
  ]);
  await expect.poll(() => downloads.length, { timeout: 10_000 }).toBe(2);

  await expect(releaseButton).toBeHidden();
  await expect(releaseButton).toBeDisabled();
  await expect(page.getByTestId('restore-result')).toContainText('Plaintext released under strong PQ archive-approval policy');

  await restoreButton.click();
  await expect(releaseButton).toBeVisible();
  await expect(releaseButton).toBeEnabled();
  await expect(page.getByTestId('restore-result')).toContainText('Plaintext release allowed under strong PQ archive-approval policy');
});

test('restore reports unpinned embedded-key qsig as self-verified when another signature is pinned', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.strongPolicyPinnedPlusSelfSignedFiles);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeEnabled();

  await evaluateAndReleaseRestore(page, 'Plaintext release: allowed by strong PQ archive-approval policy');

  const restoreResult = page.getByTestId('restore-result');
  await expect(restoreResult).toBeVisible();
  await expect(restoreResult).toContainText('Plaintext released under strong PQ archive-approval policy');
  await expect(restoreResult).toContainText('Signer pinned by external user input');
  await expect(restoreResult).toContainText('Self-verified signature');
  await expect(restoreResult).toContainText('Cryptographically self-verified, ignored for archive policy');
  await expect(restoreResult).toContainText('Archive policy satisfied');
});

test('restore reports complete-looking OTS evidence as heuristic and non-policy-satisfying', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.strongPolicySatisfiedCompleteOtsFiles);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeEnabled();
  await restoreButton.click();

  const restoreResult = page.getByTestId('restore-result');
  await expect(restoreResult).toBeVisible();
  await expect(restoreResult).toContainText('OTS evidence linked to 1 signature');
  await expect(restoreResult).toContainText('OTS proof appears complete (heuristic): 1');
  await expect(restoreResult).toContainText('Timestamp evidence does not satisfy archive policy');
  await expect(restoreResult).toContainText('Archive policy satisfied');
});

test('restore reports incomplete OTS evidence separately from archive policy', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.strongPolicySatisfiedIncompleteOtsFiles);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeEnabled();
  await restoreButton.click();

  const restoreResult = page.getByTestId('restore-result');
  await expect(restoreResult).toBeVisible();
  await expect(restoreResult).toContainText('OTS evidence linked to 1 signature');
  await expect(restoreResult).toContainText('OTS proof incomplete or pending: 1');
  await expect(restoreResult).toContainText('Timestamp evidence does not satisfy archive policy');
  await expect(restoreResult).toContainText('Archive policy satisfied');
});

test('unambiguous restore hides successor selection and states lifecycle path on decision card', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.strongPolicySatisfiedFiles);

  await expect(page.getByTestId('restore-button')).toBeEnabled();
  await expect(page.getByTestId('restore-selection')).toBeHidden();
  const preflight = page.getByTestId('restore-preflight');
  await expect(preflight).toContainText('Lifecycle path');
  await expect(preflight).toContainText('Selected automatically, no ambiguity');
});

test('ambiguous same-state cohorts stay blocked until explicit operator choice', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.ambiguousCohortFiles);

  await expect(page.getByTestId('restore-selection')).toBeVisible();
  await expect(page.getByTestId('restore-cohort-selection-group')).toBeVisible();
  await expect(page.getByTestId('restore-selection-help')).toContainText('will not auto-select an ambiguous successor path');
  await expect(page.getByTestId('restore-button')).toBeDisabled();

  const restoreInspector = page.getByTestId('restore-archive-inspector');
  await expect(restoreInspector).toBeVisible();
  await expect(restoreInspector).toContainText('Multiple archive states, same-state cohorts, or embedded lifecycle bundle variants are present');
  await expect(restoreInspector).toContainText('Maintenance signatures and source-evidence objects are separate from archive approval');
});

test('self-signed qsig warning is visible and does not satisfy any-signature policy', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.selfSignedFiles);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeEnabled();

  await restoreButton.click();

  await expect(page.getByTestId('operations-log')).toContainText('self-signed');
  await expect(page.getByTestId('operations-log')).toContainText('ignored for archive policy');
  await expect(lastToast(page)).toContainText('archive-approval signature');
  const restoreResult = page.getByTestId('restore-result');
  await expect(restoreResult).toContainText('Plaintext not released: archive policy not satisfied');
  await expect(restoreResult).toContainText('Self-verified signature');
  await expect(restoreResult).toContainText('Cryptographically self-verified, ignored for archive policy');
  await expect(restoreResult).toContainText('No verified archive-approval signer to pin');
});

test('mixed lifecycle bundle digests require explicit selection and surface a warning after restore', async ({ page }) => {
  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles(fixtures.mixedBundleFiles);

  await expect(page.getByTestId('restore-bundle-selection-group')).toBeVisible();
  await expect(page.getByTestId('restore-button')).toBeDisabled();
  const mixedInspector = page.getByTestId('restore-archive-inspector');
  await expect(mixedInspector).toBeVisible();
  await expect(mixedInspector).toContainText('This cohort carries multiple embedded lifecycle bundle digests');
  await expect(mixedInspector).toContainText('Timestamp (.ots) proofs');
  await expect(page.getByTestId('restore-bundle-selection').locator('option', {
    hasText: `Lifecycle bundle ${shortenHashForUi(fixtures.mixedBundleDigestHex)}`,
  })).toHaveCount(1);

  const digestDetails = page.getByTestId('restore-digest-details');
  await expect(digestDetails).toBeVisible();
  await expect(digestDetails.locator('summary')).toContainText('Digest details and copy');
  await expect(digestDetails.getByText(fixtures.mixedBundleDigestHex).first()).toBeHidden();
  await digestDetails.locator('summary').click();
  await expect(digestDetails).toContainText('Source filenames');
  await expect(digestDetails).toContainText('Artifact type');
  await expect(digestDetails).toContainText('Policy');
  await expect(digestDetails).toContainText('Cohort parameters');
  await expect(digestDetails).toContainText('Lifecycle-bundle digest (SHA3-512)');
  await expect(digestDetails).toContainText(fixtures.mixedBundleDigestHex);
  const copyBundleDigest = digestDetails.locator(`button[data-copy-value="${fixtures.mixedBundleDigestHex}"]`).first();
  await expect(copyBundleDigest).toHaveText('Copy bundle digest');
  await copyBundleDigest.click();
  await expect(copyBundleDigest).toHaveText('Copied');

  await page.getByTestId('restore-bundle-selection').selectOption(fixtures.mixedBundleDigestHex);
  await expect(page.getByTestId('restore-button')).toBeEnabled();

  await page.getByTestId('restore-button').click();

  const restoreResult = page.getByTestId('restore-result');
  await expect(restoreResult).toBeVisible();
  await expect(restoreResult).toContainText('Mixed embedded lifecycle bundle variants were present in the selected cohort');
});
