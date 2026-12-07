import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('payment-card example keeps format, Luhn, and PCI DSS evidence separate', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  await expect(page.locator('.cl-hero-why')).toContainText('a checksum or a business rule');
  await expect(page.locator('#mode-scope')).toContainText('FF1 and FF3-1 by themselves provide confidentiality only.');
  const panel = page.locator('article[aria-labelledby="panel1-heading"]');
  const field = panel.getByLabel('16-digit classroom value');
  const message = '0000000000000008';
  await field.fill(message);
  await expect(field).toHaveAccessibleDescription(/invented values only.*PCI DSS/);
  await expect(panel.getByRole('link', { name: 'PCI SSC guidance' })).toHaveAttribute('href', 'https://www.pcisecuritystandards.org/faqs/1117/');
  await panel.getByRole('button', { name: 'Encrypt + Decrypt' }).click();
  await expect(panel.locator('#cc-status')).toHaveText('Done.');
  await expect(panel.locator('#cc-roundtrip')).toContainText(message);
  for (const mode of ['ff1', 'ff3']) {
    const output = panel.locator('#cc-' + mode + '-out');
    await expect(output).toHaveText(/^\d{16}$/);
    const digits = Array.from(await output.innerText(), Number).reverse();
    const total = digits.reduce((sum, digit, i) => sum + (i % 2 ? (2 * digit > 9 ? 2 * digit - 9 : 2 * digit) : digit), 0);
    await expect(panel.locator('#cc-' + mode + '-luhn')).toHaveText(total % 10 === 0 ? 'Luhn valid' : 'Luhn invalid');
  }
  const results = await new AxeBuilder({ page }).include('article[aria-labelledby="panel1-heading"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(results.violations).toEqual([]);
});
