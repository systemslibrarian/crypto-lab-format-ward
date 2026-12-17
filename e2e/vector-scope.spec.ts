import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the published examples identify their actual modes and key sizes', async ({ page }) => {
  await page.goto('.');
  const scope = page.getByRole('region', { name: 'References and verification status' });
  await expect(scope.locator('#vector-status')).toHaveText(
    'Vector smoke check passed: FF1 (AES-256) and historical FF3-1 (AES-128) each matched one published encryption example.',
  );
  await expect(scope).toContainText('The browser demo has no NIST validation.');
  await expect(scope).toContainText('The interactive FF3-1 comparison uses AES-256.');

  await page.locator('#rounds-run').click();
  await expect(page.locator('#rounds-final')).toHaveText('Ciphertext: 1001623463');
  const scan = await new AxeBuilder({ page }).include('#vector-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
