import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('card format error identifies the classroom value until it is corrected', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const panel = page.locator('article[aria-labelledby="panel1-heading"]');
  const value = panel.getByLabel('16-digit classroom value');
  const run = panel.getByRole('button', { name: 'Encrypt + Decrypt' });
  const status = panel.locator('#cc-status');
  const roundTrip = panel.locator('#cc-roundtrip');

  await value.fill('0000-0000-0000-0008');
  await run.press('Enter');
  await expect(roundTrip).toContainText('0000000000000008');
  await value.fill('0000-0000-0000-008');
  await expect(roundTrip).toHaveText('—');
  await run.press('Enter');
  await expect(value).toBeFocused();
  await expect(value).toHaveAttribute('aria-invalid', 'true');
  await expect(value).toHaveAccessibleDescription(/invented values only.*PCI DSS.*Enter 16 digits/);

  await panel.getByLabel('FF1 tweak (hex)', { exact: true }).fill('00');
  await expect(value).toHaveAttribute('aria-invalid', 'true');
  await expect(value).toHaveAccessibleDescription(/Enter 16 digits/);

  const scan = await new AxeBuilder({ page }).include('article[aria-labelledby="panel1-heading"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await value.fill('0000 0000 0000 0008');
  await expect(value).not.toHaveAttribute('aria-invalid', 'true');
  await expect(value).toHaveAccessibleDescription(/invented values only.*PCI DSS/);
  await expect(value).not.toHaveAccessibleDescription(/Enter 16 digits/);
  await run.press('Enter');
  await expect(status).toHaveText('Both decryptions match the input digits. Luhn checks are shown separately.');
  await expect(roundTrip).toContainText('0000000000000008');
  for (const mode of ['ff1', 'ff3']) {
    const ciphertext = await panel.locator('#cc-' + mode + '-out').innerText();
    expect(ciphertext).toMatch(/^\d{16}$/);
    const sum = [...ciphertext].reverse().map(Number).reduce((total, digit, index) => {
      const term = index % 2 === 0 ? digit : digit * 2;
      return total + (term > 9 ? term - 9 : term);
    }, 0);
    await expect(panel.locator('#cc-' + mode + '-luhn')).toHaveText(sum % 10 === 0 ? 'Luhn valid' : 'Luhn invalid');
  }
});
