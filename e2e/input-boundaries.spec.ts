import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test('FF1 column addition keeps the correct round width, including leading zeros', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('.');
  await page.locator('#rounds-plain').fill('0123400');
  await page.locator('#rounds-run').click();
  await expect(page.locator('#rounds-status')).toHaveText('Done.');

  const zoom = page.locator('#round-zoom-body');
  await expect(page.locator('#rounds-param-gloss')).toContainText('u at even indices and v at odd indices');
  for (const [index, width] of [[0, 3], [1, 4]]) {
    await page.locator('#round-zoom-select').selectOption(String(index));
    const digits = (await page.locator('#rounds-tbody tr').nth(index).locator('td').allTextContents()).map(value => value.trim());
    const sum = BigInt(digits[2]) + BigInt(digits[4]);
    const remainder = (sum % (10n ** BigInt(width))).toString().padStart(width, '0');
    if (index === 1) expect(remainder).toBe('0900');
    expect(digits[5]).toBe(remainder);
    await expect(zoom.locator('.col-add-grid')).toContainText(`mod r^m  ${remainder}`);
    await expect(zoom.locator('.col-add-note')).toContainText(`Keep the rightmost ${width} digits`);
    await expect(zoom.locator('.col-add-note')).toContainText('whole multiples of the modulus');
  }
  const scan = await new AxeBuilder({ page }).include('#round-zoom-body')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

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
