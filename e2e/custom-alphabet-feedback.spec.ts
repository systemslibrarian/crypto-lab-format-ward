import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('an invalid custom alphabet focuses its field and describes the error', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  const panel = page.getByRole('article', { name: /Custom Alphabet/ });
  const alphabet = panel.getByLabel(/Alphabet \(one Unicode code point/);
  const plaintext = panel.getByLabel('Plaintext', { exact: true });
  const run = panel.getByRole('button', { name: 'Encrypt + Decrypt' });

  await alphabet.fill('00123456789');
  await run.press('Enter');
  await expect(alphabet).toBeFocused();
  await expect(alphabet).toHaveAttribute('aria-invalid', 'true');
  await expect(alphabet).toHaveAccessibleDescription('Custom alphabet cannot contain duplicate symbols.');
  await expect(panel.locator('#custom-out')).toHaveText('-');
  const audit = await new AxeBuilder({ page })
    .include('article:has(#panel4-heading)')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(audit.violations).toEqual([]);

  await alphabet.fill('0123456789');
  await expect(alphabet).not.toHaveAttribute('aria-invalid');
  await expect(alphabet).not.toHaveAttribute('aria-describedby');
  await plaintext.fill('0123456789');
  await run.press('Enter');
  await expect(run).toBeFocused();
  await expect(panel.locator('#custom-back')).toHaveText('0123456789');
});
