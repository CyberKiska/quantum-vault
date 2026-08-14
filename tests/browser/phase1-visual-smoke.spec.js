import {
  expect,
  expectNoHorizontalOverflow,
  getBrowserFixtureSet,
  openProMode,
  test,
} from './support/phase1-ui-support.mjs';

let fixtures;

test.beforeAll(async () => {
  fixtures = await getBrowserFixtureSet();
});

test('narrow layouts do not horizontally overflow with long filenames and digest details', async ({ page }) => {
  const viewportWidths = [320, 375, 768, 1280];
  const longName = `${'quarterly-custody-rotation-restore-artifact-'.repeat(5)}.plaintext`;

  for (const width of viewportWidths) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('/');
    await expect(page.locator('script[type="module"][src*="assets/main.js"]')).toHaveAttribute('integrity', /.+/);

    await page.locator('#liteFilesInput').setInputFiles({
      name: longName,
      mimeType: 'application/octet-stream',
      buffer: Buffer.from('responsive-layout-check'),
    });
    await expect(page.locator('#liteFilesList .file-name')).toContainText('Plaintext selection ready (1 file)');
    expect(await page.locator('body').innerText()).not.toContain(longName);
    await expectNoHorizontalOverflow(page);

    await openProMode(page);
    await page.getByTestId('tab-restore').click();
    await page.getByTestId('restore-input').setInputFiles(fixtures.mixedBundleFiles);
    const digestDetails = page.getByTestId('restore-digest-details');
    await expect(digestDetails).toBeVisible();
    await digestDetails.locator('summary').click();
    await expect(digestDetails).toContainText(fixtures.mixedBundleDigestHex);
    await expectNoHorizontalOverflow(page);
  }
});
