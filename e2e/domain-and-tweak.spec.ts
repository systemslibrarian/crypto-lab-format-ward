import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('domain size uses whole inputs and the two independent classroom cutoffs', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const radix = page.locator('#fail-dom-radix');
  const length = page.locator('#fail-dom-len');
  const result = page.locator('#fail-dom-out');
  await length.fill('5.5');
  await expect(result).toHaveText(/Enter whole numbers/);
  await length.fill('5');
  await expect(result).toContainText('10^5 = 100,000');
  await expect(result).toContainText('Within this lesson’s 100,000-query budget');
  await expect(result).toContainText('REJECTED');
  await expect(result).toContainText('proposed FF1 minimum of 1,000,000 in the 2025 second public draft');
  await length.fill('6');
  await expect(result).toContainText('10^6 = 1,000,000');
  await expect(result).toContainText('Outside this lesson’s 100,000-query budget');
  await expect(result).toContainText('Meets the proposed FF1 minimum domain size in the 2025 second public draft.');
  await radix.fill('10.5');
  await expect(result).toHaveText(/Enter whole numbers/);
  await radix.fill('65536');
  await length.fill('64');
  await expect(result).toContainText('2^1024.0');
  await expect(result).not.toContainText('Infinity');
  await expect(length).toBeFocused();
  expect(errors).toEqual([]);
  const { violations } = await new AxeBuilder({ page }).include('#fail-dom-out').include('.inline-fields:has(#fail-dom-radix)')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('tweak comparisons retire old evidence and distinguish measurement from expectation', async ({ page }) => {
  await page.goto('./');
  const plain = page.locator('#fail-av-plain');
  const status = page.locator('#fail-av-status');
  const ct1 = page.locator('#fail-av-ct1');
  const ct2 = page.locator('#fail-av-ct2');
  await plain.fill('001234');
  await page.locator('#fail-av-run').click();
  await expect(ct1).toHaveText(/^\d{6}$/);
  await expect(ct2).toHaveText(/^\d{6}$/);
  const [a, b] = await Promise.all([ct1.innerText(), ct2.innerText()]);
  const changed = [...a].filter((digit, i) => digit !== b[i]).length;
  await expect(status).toContainText(`${changed}/6 symbols changed`);
  await expect(status).toContainText('same output can occur under different tweaks');
  await plain.fill('001235');
  for (const selector of ['#fail-av-ct1', '#fail-av-ct2', '#fail-av-tweak1', '#fail-av-tweak2']) {
    await expect(page.locator(selector)).toHaveText('-');
  }
  await expect(status).toContainText('Input changed');
  await page.locator('#fail-av-run').click();
  await expect(ct1).toHaveText(/^\d{6}$/);
  await page.locator('#fail-tweak').fill('zz');
  await expect(ct1).toHaveText('-');
  await page.locator('#fail-av-run').click();
  await expect(ct2).toHaveText('-');
  await expect(status).toContainText(/hex/i);
});

test('the point of the one-bit change is explicit in the tweak byte sequence', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  await page.getByLabel('Shared AES-256 Key (hex)').fill('00'.repeat(32));
  await page.getByLabel('Shared FF1 tweak (hex)').fill('123456');
  await page.getByRole('button', { name: 'Compare tweaks' }).press('Enter');
  await expect(page.locator('#fail-av-tweak1')).toHaveText('123456');
  await expect(page.locator('#fail-av-tweak2')).toHaveText('133456');
  await expect(page.getByText('low bit of the first byte flipped', { exact: false })).toBeVisible();
  await expect(page.getByText('underlined digits changed', { exact: false })).toBeVisible();
  await expect(page.locator('#fail-av-ct2 .diff').first()).toHaveCSS('text-decoration-line', 'underline');
  const { violations } = await new AxeBuilder({ page }).include('.results:has(#fail-av-ct2)')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('equality evidence follows the current input list', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  const list = page.locator('#fail-eq-list');
  const table = page.locator('#fail-eq-tablewrap');
  const button = page.locator('#fail-eq-run');
  const status = page.locator('#fail-eq-status');
  await list.fill('100000\n200000\n100000');
  await button.press('Enter');
  await expect(button).toBeFocused();
  await expect(status).toHaveText('Repeated ciphertext values: 1. Rows with repeated ciphertext: 2 of 3.');
  await expect(table.locator('tbody tr')).toHaveCount(3);
  const rows = table.locator('tbody tr');
  expect(await rows.nth(0).locator('td code').nth(1).textContent()).toBe(
    await rows.nth(2).locator('td code').nth(1).textContent()
  );
  await list.fill('100000\n200000\n300000');
  await expect(table).toBeHidden();
  await button.press('Enter');
  await expect(status).toHaveText('Repeated ciphertext values: 0. Rows with repeated ciphertext: 0 of 3.');
  await expect(table.locator('.leak-tag')).toHaveCount(0);
  const results = await new AxeBuilder({ page }).include('#fail-eq-status').include('#fail-eq-tablewrap')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(results.violations).toEqual([]);
  await list.fill('100000\n3');
  await expect(table).toBeHidden();
  await button.click();
  await expect(table).toBeHidden();
  await expect(page.locator('#fail-eq-status')).toHaveText("FF1 requires at least 2 symbols.");
});
