import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('ordinary Format Ward panels state the enforced decimal and Unicode boundaries', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');

  const roundsInput = page.locator('#rounds-plain');
  await expect.soft(roundsInput).toHaveAccessibleName('Plaintext (at least 6 digits)', { timeout: 750 });
  await roundsInput.fill('01234');
  await page.locator('#rounds-run').click();
  await expect.soft(page.locator('#rounds-status')).toContainText('at least 6 digits', { timeout: 750 });
  await roundsInput.fill('012345');
  await page.locator('#rounds-run').click();
  await expect(page.locator('#rounds-status')).toHaveText('Done.');
  await expect(page.locator("#rounds-tbody tr")).toHaveCount(10);
  await expect.soft(page.locator('#cmp-plain')).toHaveAccessibleName('Plaintext (6–56 digits)', { timeout: 750 });

  const message = 'A 🔏A 🔏A 🔏A 🔏A 🔏';
  const symbols = Array.from(message).length;
  await page.locator('#custom-alphabet').fill('A 🔏');
  await page.locator('#custom-plain').fill(message);
  await page.locator('#custom-run').click();
  await expect(page.locator('#custom-back')).toHaveJSProperty('textContent', message);
  const cipher = (await page.locator('#custom-out').textContent())!;
  expect(Array.from(cipher)).toHaveLength(symbols);
  await expect.soft(page.locator('#custom-cipher-len')).toHaveText(String(symbols), { timeout: 750 });
  await expect.soft(page.locator('#custom-back')).toHaveCSS('white-space', 'break-spaces', { timeout: 750 });

  await page.locator('#custom-plain').fill('🔏');
  await expect.soft(page.locator('#custom-cipher-len')).toHaveText('-', { timeout: 750 });
  const axe = await new AxeBuilder({ page }).include('#rounds-plain').include('#custom-plain')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
});
