import { expect, test } from '@playwright/test';

/**
 * Editing an input must retire the result computed from the previous input.
 *
 * Panels 2-4 had no input-revision guard, so after a successful run the old
 * ciphertext, the old round-trip value, the old symbol count and "Done." stayed
 * on screen beside the newly edited input. A reader comparing the two saw a
 * result that did not belong to the input next to it.
 */

const PLACEHOLDER = '-';

test('the masked panel retires its result when the input changes', async ({ page }) => {
  await page.goto('/');
  // The panel ships the SSN format with a synthetic 123-45-6789 example.
  await page.click('#mask-run');
  await expect(page.locator('#mask-status')).toContainText('Done.');
  const first = await page.locator('#mask-out').textContent();
  expect(first).not.toBe(PLACEHOLDER);

  await page.fill('#mask-plain', '123-45-6780');
  await expect(page.locator('#mask-out')).toHaveText(PLACEHOLDER);
  await expect(page.locator('#mask-back')).toHaveText(PLACEHOLDER);
  await expect(page.locator('#mask-mask')).toHaveText(PLACEHOLDER);
  await expect(page.locator('#mask-status')).not.toContainText('Done.');
});

test('the custom-alphabet panel retires its result and symbol count', async ({ page }) => {
  await page.goto('/');
  await page.click('#custom-run');
  await expect(page.locator('#custom-status')).toContainText('Done.');
  const count = await page.locator('#custom-len').textContent();
  expect(count).not.toBe(PLACEHOLDER);

  const alphabet = await page.inputValue('#custom-alphabet');
  await page.fill('#custom-plain', alphabet.slice(0, 1).repeat(12));
  await expect(page.locator('#custom-len')).toHaveText(PLACEHOLDER);
  await expect(page.locator('#custom-out')).toHaveText(PLACEHOLDER);
  await expect(page.locator('#custom-back')).toHaveText(PLACEHOLDER);
  await expect(page.locator('#custom-status')).not.toContainText('Done.');
});

test('the comparison panel retires both ciphertexts and both timings', async ({ page }) => {
  await page.goto('/');
  await page.click('#cmp-run');
  await expect(page.locator('#cmp-status')).toContainText('Done.');
  expect(await page.locator('#cmp-ff1-out').textContent()).not.toBe(PLACEHOLDER);

  await page.fill('#cmp-plain', '24681357');
  for (const id of ['#cmp-ff1-out', '#cmp-ff3-out', '#cmp-ff1-time', '#cmp-ff3-time']) {
    await expect(page.locator(id)).toHaveText(PLACEHOLDER);
  }
  await expect(page.locator('#cmp-status')).not.toContainText('Done.');
});
