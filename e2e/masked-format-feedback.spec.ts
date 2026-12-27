import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('masked format explains invalid values and announces the current round trip', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  const panel = page.getByRole('article', { name: /SSN \/ Phone \/ Postal Code/ });
  const format = panel.getByLabel('Format', { exact: true });
  const value = panel.getByLabel('Value', { exact: true });
  const run = panel.getByRole('button', { name: 'Encrypt + Decrypt' });
  const status = panel.getByRole('status');
  const whitespaceHelp = 'Outer whitespace is ignored. The format check uses the digits and separators inside it.';

  await format.selectOption('phone');
  await run.press('Enter');
  await expect(value).toBeFocused();
  await expect(value).toHaveAttribute('aria-invalid', 'true');
  await expect(value).toHaveAccessibleDescription(`${whitespaceHelp} Phone must be in XXX-XXX-XXXX format.`);
  await expect(panel.locator('#mask-out')).toHaveText('-');

  await value.fill('012-345-6789');
  await expect(value).not.toHaveAttribute('aria-invalid', 'true');
  await expect(value).toHaveAccessibleDescription(whitespaceHelp);
  // NIST FF1 Sample 7, with the telephone panel's separators added.
  await panel.getByLabel('AES-256 Key (hex)', { exact: true })
    .fill('2b7e151628aed2a6abf7158809cf4f3cef4359d8d580aa4f7f036d6f04fc6a94');
  await panel.getByLabel('FF1 tweak (hex)', { exact: true }).fill('');
  await run.press('Enter');
  await expect(run).toBeFocused();
  await expect(status).toHaveText('Decryption restored the input digits and separators.');
  const results = panel.getByRole('region', { name: 'Masked format results' });
  await expect(results).toContainText('EEE-EEE-EEEE');
  await expect(results).toContainText('665-766-7009');
  await expect(results).toContainText('012-345-6789');

  await format.selectOption('zip');
  await value.fill('00001');
  await expect(panel.locator('#mask-back')).toHaveText('-');
  await run.press('Enter');
  await expect(status).toContainText('10^5 is below the proposed FF1 minimum');
  await expect(value).not.toHaveAttribute('aria-invalid', 'true');
  await expect(panel.locator('#mask-out')).toHaveText('-');

  const audit = await new AxeBuilder({ page })
    .include('article:has(#panel2-heading)')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(audit.violations).toEqual([]);
});
