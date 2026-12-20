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
  await expect(panel.locator('#cc-status')).toHaveText('Both decryptions match the input digits. Luhn checks are shown separately.');
  await expect(panel.locator('#cc-roundtrip')).toContainText(message);
  const details = panel.getByRole('region', { name: 'Card format results' });
  await expect(details.locator('[aria-live], [role="status"], output')).toHaveCount(0);
  await expect(details).toContainText('FF1 ciphertext');
  await expect(details).toContainText('FF3-1 ciphertext');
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

test('a failed card key generation reports the failure and keeps the previous result', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const key = page.locator('#cc-key');
  const generate = page.getByRole('button', { name: 'Generate new AES-256 key for credit card panel' });
  const generationStatus = page.locator('#cc-key-status');
  const roundtrip = page.locator('#cc-roundtrip');
  const previousKey = await key.inputValue();
  await page.locator('#cc-run').press('Enter');
  await expect(page.locator('#cc-status')).toHaveText('Both decryptions match the input digits. Luhn checks are shown separately.');
  const previousResult = await roundtrip.innerText();

  await page.evaluate(() => {
    Object.defineProperty(crypto, 'getRandomValues', {
      configurable: true,
      value() { throw new DOMException('Simulated random source failure', 'OperationError'); },
    });
  });
  await generate.press('Enter');
  await expect(generationStatus).toHaveAttribute('role', 'status');
  await expect(generationStatus).toHaveText('Could not generate a key. The key field is unchanged.');
  await expect(generate).toBeFocused();
  await expect(key).toHaveValue(previousKey);
  await expect(roundtrip).toHaveText(previousResult);

  await page.evaluate(() => Reflect.deleteProperty(crypto, 'getRandomValues'));
  await generate.press('Enter');
  await expect(generationStatus).toBeEmpty();
  await expect(key).not.toHaveValue(previousKey);
  await expect(roundtrip).toHaveText('—');
});
