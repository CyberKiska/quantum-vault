import { expect, test } from '@playwright/test';

test('framed execution fails closed before application initialization', async ({ page }) => {
  await page.goto('/');
  await page.evaluate(() => {
    const frame = document.createElement('iframe');
    frame.dataset.testid = 'framed-application';
    frame.src = window.location.href;
    document.body.appendChild(frame);
  });

  const framedApplication = page.frameLocator('[data-testid="framed-application"]');
  await expect(framedApplication.getByRole('alert')).toContainText(
    'Quantum Vault refuses to run inside another page',
  );
  await expect(framedApplication.locator('.app-shell')).toHaveCount(0);
});
