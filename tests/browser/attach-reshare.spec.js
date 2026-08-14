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

test('attach rejects legacy manifest-side files with the explicit unsupported label', async ({ page }) => {
  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-input').setInputFiles(fixtures.legacyManifestFiles);

  await expect(page.getByTestId('attach-status-text')).toHaveText('Unsupported attach input');
  await expect(page.getByTestId('attach-inline-error')).toBeVisible();
  await expect(page.getByTestId('attach-inline-error')).toContainText('Remove legacy manifest-side files');
  await expect(page.getByTestId('attach-button')).toBeDisabled();
});

test('attach fails closed when OTS does not match any loaded detached signature', async ({ page }) => {
  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-input').setInputFiles(fixtures.attachWrongOtsFiles);

  const attachButton = page.getByTestId('attach-button');
  await expect(attachButton).toBeEnabled();

  let downloadCount = 0;
  page.on('download', () => {
    downloadCount += 1;
  });

  await attachButton.click();

  await expect(lastToast(page)).toContainText('does not match any detached signature');
  await expect(page.getByTestId('attach-inline-error')).toBeVisible();
  await expect(page.getByTestId('attach-inline-error')).toContainText('Check that each OTS proof targets a loaded detached signature');
  await expect(page.getByTestId('attach-result')).toBeHidden();
  expect(downloadCount).toBe(0);
});
test('archive-approval attach imports qsig plus pqpk and restore requires the pqpk again as an external pin', async ({ page }) => {
  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-channel').selectOption('archive-approval');
  await page.getByTestId('attach-input').setInputFiles(fixtures.archiveApprovalAttachBaseFiles);

  const attachButton = page.getByTestId('attach-button');
  await expect(attachButton).toBeEnabled();
  await expect(page.getByTestId('attach-partial-ack-panel')).toBeHidden();

  const [bundleDownload] = await Promise.all([
    page.waitForEvent('download'),
    attachButton.click(),
  ]);
  const updatedBundle = await payloadFromDownload(bundleDownload);

  await expect(page.getByTestId('attach-result')).toBeVisible();
  await expect(page.getByTestId('attach-result')).toContainText('Archive-approval signatures merged');
  await expect(page.getByTestId('attach-result')).toContainText('OTS evidence targets detached signature bytes by SHA-256(signatureBytes), not archive-state or lifecycle-bundle bytes');
  await expect(page.getByTestId('attach-result')).toContainText('Timestamp evidence does not satisfy archive policy');

  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles([
    ...fixtures.archiveApprovalAttachRestoreShardFiles,
    updatedBundle,
  ]);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeEnabled();
  await restoreButton.click();
  await expect(page.getByTestId('restore-inline-error')).toBeVisible();
  await expect(page.getByTestId('restore-inline-error')).toContainText('verified archive-approval signatures lack an external signer pin');
  await expect(page.getByTestId('operations-log')).toContainText('lifecycle-bundle key material is mutable and is not an external trust anchor');
  await expect(page.getByTestId('restore-result')).toBeHidden();

  await page.getByTestId('restore-input').setInputFiles([
    ...fixtures.archiveApprovalAttachRestoreShardFiles,
    updatedBundle,
    fixtures.archiveApprovalAttachRestorePqpkFile,
  ]);

  await expect(restoreButton).toBeEnabled();
  await evaluateAndReleaseRestore(page, 'Plaintext release: allowed by strong PQ archive-approval policy');

  const restoreResult = page.getByTestId('restore-result');
  await expect(restoreResult).toBeVisible();
  await expect(restoreResult).toContainText('Plaintext released under strong PQ archive-approval policy');
  await expect(restoreResult).toContainText('Strong PQ archive-approval signature verified');
  await expect(restoreResult).toContainText('Archive-approval signer pin');
  await expect(restoreResult).toContainText('Signer pinned by external user input');
  await expect(restoreResult).toContainText('Signature verified with bundled key (not a trust anchor)');
  await expect(restoreResult).toContainText('Archive policy satisfied');
});

test('partial shard attach requires explicit acknowledgement before rewriting selected shards', async ({ page }) => {
  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-channel').selectOption('archive-approval');
  await page.getByTestId('attach-input').setInputFiles(fixtures.archiveApprovalPartialShardAttachFiles);

  const attachButton = page.getByTestId('attach-button');
  const partialAckPanel = page.getByTestId('attach-partial-ack-panel');
  const partialAck = page.getByTestId('attach-partial-ack');

  await expect(partialAckPanel).toBeVisible();
  await expect(partialAckPanel).toContainText('only the selected shard files will be rewritten');
  await expect(page.getByTestId('attach-status-text')).toContainText('Partial rewrite: acknowledgement required');
  await expect(attachButton).toBeDisabled();

  await partialAck.check();
  await expect(attachButton).toBeEnabled();

  const downloads = [];
  page.on('download', (download) => {
    downloads.push(download);
  });
  await Promise.all([
    page.waitForEvent('download'),
    attachButton.click(),
  ]);
  await expect(page.getByTestId('attach-result')).toBeVisible();
  await expect(page.getByTestId('attach-result')).toContainText('Only 2/5 selected shard files were rewritten');
  await expect(page.getByTestId('attach-result')).toContainText('other shards may still carry older embedded lifecycle-bundle bytes');
  await expect.poll(() => downloads.length, { timeout: 10_000 }).toBe(3);
});

test('reshare exposes the transition-record export for external maintenance signing', async ({ page }) => {
  await openProTab(page, 'tab-reshare');
  await page.getByTestId('reshare-input').setInputFiles(fixtures.reshareExportFiles);

  const reshareButton = page.getByTestId('reshare-button');
  await expect(reshareButton).toBeEnabled();
  await reshareButton.click();

  const reshareResult = page.getByTestId('reshare-result');
  await expect(reshareResult).toBeVisible();
  await expect(reshareResult).toContainText('Transition record emitted');
  await expect(page.getByTestId('reshare-export-transition-record')).toBeVisible();

  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByTestId('reshare-export-transition-record').click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/\.transition-record\.json$/i);
});

test('maintenance attach imports detached qsig evidence and restore reports it separately from archive approval', async ({ page }) => {
  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-channel').selectOption('maintenance');
  await page.getByTestId('attach-input').setInputFiles([
    ...fixtures.maintenanceAttachBaseFiles,
    ...fixtures.maintenanceAttachSignatureFiles,
  ]);

  const attachButton = page.getByTestId('attach-button');
  await expect(attachButton).toBeEnabled();

  const [bundleDownload] = await Promise.all([
    page.waitForEvent('download'),
    attachButton.click(),
  ]);
  const updatedBundle = await payloadFromDownload(bundleDownload);

  await expect(page.getByTestId('attach-result')).toBeVisible();
  await expect(page.getByTestId('attach-result')).toContainText('Maintenance signatures merged');

  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles([
    ...fixtures.maintenanceRestoreShardFiles,
    updatedBundle,
  ]);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeEnabled();
  await evaluateAndReleaseRestore(page, 'Plaintext release: allowed by integrity-only policy');

  const restoreResult = page.getByTestId('restore-result');
  await expect(restoreResult).toBeVisible();
  await expect(restoreResult).toContainText('Plaintext released under integrity-only policy');
  await expect(restoreResult).toContainText('Maintenance signature verified');
  await expect(restoreResult).toContainText('No cryptographically verified archive-approval signature over archive-state');
  await expect(restoreResult).toContainText('Archive policy satisfied');
});

test('maintenance attach rejects a qsig signed over archive-state bytes instead of the transition record', async ({ page }) => {
  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-channel').selectOption('maintenance');
  await page.getByTestId('attach-input').setInputFiles(fixtures.maintenanceWrongTargetFiles);
  await openArchiveReviewHub(page, 'attach');

  const bindingPreview = page.getByTestId('attach-target-binding-preview');
  await expect(bindingPreview).toBeVisible();
  await expect(bindingPreview).toContainText('transition:sha3-512:');

  const attachButton = page.getByTestId('attach-button');
  await expect(attachButton).toBeEnabled();

  let downloadCount = 0;
  page.on('download', () => {
    downloadCount += 1;
  });

  await attachButton.click();

  await expect(lastToast(page)).toContainText('no provided .pqpk file matches this detached PQ signature');
  await expect(page.getByTestId('attach-result')).toBeHidden();
  expect(downloadCount).toBe(0);
});
test('source-evidence builder preview states archive policy and blocks export until digests are valid', async ({ page }) => {
  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-channel').selectOption('source-evidence');

  const preview = page.getByTestId('source-evidence-export-preview');
  await expect(preview).toBeVisible();
  await expect(preview).toContainText('never satisfies archive restore policy');

  const exportBtn = page.getByTestId('source-evidence-export');
  await expect(exportBtn).toBeDisabled();

  await page.locator('#sourceEvidenceDigestRows .source-evidence-digest-value').first().fill('gg'.repeat(64));
  await expect(exportBtn).toBeDisabled();
  await expect(preview).toContainText('invalid');

  await page.locator('#sourceEvidenceDigestRows .source-evidence-digest-value').first().fill('aa'.repeat(63));
  await expect(exportBtn).toBeDisabled();

  await page.locator('#sourceEvidenceDigestRows .source-evidence-digest-value').first().fill('ab'.repeat(64));
  await expect(exportBtn).toBeEnabled();
});

test('source-evidence apply one file fills every digest row using each row algorithm', async ({ page }) => {
  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-channel').selectOption('source-evidence');

  await page.getByTestId('source-evidence-add-digest').click();
  await page.locator('#sourceEvidenceDigestRows .source-evidence-digest-alg').nth(1).selectOption('SHA-256');

  const expectedSha3_512 =
    'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0';

  const [fileChooser] = await Promise.all([
    page.waitForEvent('filechooser'),
    page.getByTestId('source-evidence-apply-file-all').click(),
  ]);
  await fileChooser.setFiles({
    name: 'probe.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('abc', 'utf8'),
  });

  await expect(page.locator('#sourceEvidenceDigestRows .source-evidence-digest-value').nth(0)).toHaveValue(expectedSha3_512);
  await expect(page.locator('#sourceEvidenceDigestRows .source-evidence-digest-value').nth(1)).toHaveValue(
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );

  await expect(page.getByTestId('toast').last()).toContainText('Source evidence:');
});

test('attach target-binding preview reflects channel, archive binding, and shard rewrite mode', async ({ page }) => {
  await openProTab(page, 'tab-attach');

  await page.getByTestId('attach-input').setInputFiles(fixtures.archiveApprovalAttachBaseFiles);
  await openArchiveReviewHub(page, 'attach');
  let preview = page.getByTestId('attach-target-binding-preview');
  await expect(preview).toBeVisible();
  await expect(preview).toContainText('Archive approval');
  await expect(preview).toContainText('state:');
  await expect(preview).toContainText('bundle-only');
  await expect(preview).toContainText('Archive policy binding: verified signatures on this channel can satisfy archive restore policy');

  await page.getByTestId('attach-channel').selectOption('maintenance');
  await page.getByTestId('attach-input').setInputFiles(fixtures.maintenanceWrongTargetFiles);
  await openArchiveReviewHub(page, 'attach');
  preview = page.getByTestId('attach-target-binding-preview');
  await expect(preview).toContainText('Maintenance');
  await expect(preview).toContainText('transition:sha3-512:');
  await expect(preview).toContainText('does not satisfy archive restore policy by itself');

  await page.getByTestId('attach-channel').selectOption('source-evidence');
  await page.getByTestId('attach-input').setInputFiles(fixtures.sourceEvidenceWrongTargetFiles);
  await openArchiveReviewHub(page, 'attach');
  preview = page.getByTestId('attach-target-binding-preview');
  await expect(preview).toContainText('Source evidence');
  await expect(preview).toContainText('source-evidence:sha3-512:');

  await page.getByTestId('attach-channel').selectOption('archive-approval');
  await page.getByTestId('attach-input').setInputFiles(fixtures.archiveApprovalPartialShardAttachFiles);
  await openArchiveReviewHub(page, 'attach');
  preview = page.getByTestId('attach-target-binding-preview');
  await expect(preview).toContainText('partial cohort');
});

test('source-evidence builder exports canonical JSON for external signing, re-imports the matching qsig, and restore reports it separately', async ({ page }) => {
  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-channel').selectOption('source-evidence');
  await page.getByTestId('source-evidence-object-type').fill('archive-state-descriptor');
  await page.locator('#sourceEvidenceDigestRows .source-evidence-digest-value').first().fill('ab'.repeat(64));
  await page.getByTestId('source-evidence-external-refs').fill('sig:browser-review-1');

  const [sourceEvidenceDownload] = await Promise.all([
    page.waitForEvent('download'),
    page.getByTestId('source-evidence-export').click(),
  ]);
  const sourceEvidencePayload = await payloadFromDownload(sourceEvidenceDownload);
  const qsig = buildQsigFixture(new Uint8Array(sourceEvidencePayload.buffer));
  const sourceEvidenceSignaturePayload = {
    name: 'source-evidence.qsig',
    mimeType: 'application/octet-stream',
    buffer: Buffer.from(qsig.qsigBytes),
  };
  const sourceEvidencePinPayload = {
    name: 'source-evidence.pqpk',
    mimeType: 'application/octet-stream',
    buffer: Buffer.from(qsig.pqpkBytes),
  };

  await page.getByTestId('attach-input').setInputFiles([
    ...fixtures.sourceEvidenceAttachBaseFiles,
    sourceEvidencePayload,
    sourceEvidenceSignaturePayload,
    sourceEvidencePinPayload,
  ]);

  const attachButton = page.getByTestId('attach-button');
  await expect(attachButton).toBeEnabled();

  const [bundleDownload] = await Promise.all([
    page.waitForEvent('download'),
    attachButton.click(),
  ]);
  const updatedBundle = await payloadFromDownload(bundleDownload);

  await expect(page.getByTestId('attach-result')).toBeVisible();
  await expect(page.getByTestId('attach-result')).toContainText('Source-evidence signatures merged');

  await openProTab(page, 'tab-restore');
  await page.getByTestId('restore-input').setInputFiles([
    ...fixtures.sourceEvidenceRestoreShardFiles,
    updatedBundle,
  ]);

  const restoreButton = page.getByTestId('restore-button');
  await expect(restoreButton).toBeEnabled();
  await evaluateAndReleaseRestore(page, 'Plaintext release: allowed by integrity-only policy');

  const restoreResult = page.getByTestId('restore-result');
  await expect(restoreResult).toBeVisible();
  await expect(restoreResult).toContainText('Plaintext released under integrity-only policy');
  await expect(restoreResult).toContainText('Source-evidence signature verified');
  await expect(restoreResult).toContainText('No cryptographically verified archive-approval signature over archive-state');
  await expect(restoreResult).toContainText('Archive policy satisfied');
});

test('source-evidence attach rejects a qsig signed over archive-state bytes instead of source-evidence JSON', async ({ page }) => {
  await openProTab(page, 'tab-attach');
  await page.getByTestId('attach-channel').selectOption('source-evidence');
  await page.getByTestId('attach-input').setInputFiles(fixtures.sourceEvidenceWrongTargetFiles);
  await openArchiveReviewHub(page, 'attach');

  const bindingPreview = page.getByTestId('attach-target-binding-preview');
  await expect(bindingPreview).toBeVisible();
  await expect(bindingPreview).toContainText('source-evidence:sha3-512:');

  const attachButton = page.getByTestId('attach-button');
  await expect(attachButton).toBeEnabled();

  let downloadCount = 0;
  page.on('download', () => {
    downloadCount += 1;
  });

  await attachButton.click();

  await expect(lastToast(page)).toContainText('no provided .pqpk file matches this detached PQ signature');
  await expect(page.getByTestId('attach-result')).toBeHidden();
  expect(downloadCount).toBe(0);
});
