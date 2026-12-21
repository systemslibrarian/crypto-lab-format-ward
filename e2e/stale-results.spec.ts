import { expect, test } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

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
  await page.goto('./');
  // The panel ships the SSN format with a synthetic 123-45-6789 example.
  await page.click('#mask-run');
  await expect(page.locator('#mask-status')).toHaveText('Decryption restored the input digits and separators.');
  const first = await page.locator('#mask-out').textContent();
  expect(first).not.toBe(PLACEHOLDER);

  await page.fill('#mask-plain', '123-45-6780');
  await expect(page.locator('#mask-out')).toHaveText(PLACEHOLDER);
  await expect(page.locator('#mask-back')).toHaveText(PLACEHOLDER);
  await expect(page.locator('#mask-mask')).toHaveText(PLACEHOLDER);
  await expect(page.locator('#mask-status')).toContainText('Input changed.');
});

test('the custom-alphabet panel retires its result and symbol count', async ({ page }) => {
  await page.goto('./');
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
  await page.goto('./');
  await page.click('#cmp-run');
  await expect(page.locator('#cmp-status')).toHaveText('Both ciphertexts match the input format of 18 decimal digits.');
  expect(await page.locator('#cmp-ff1-out').textContent()).not.toBe(PLACEHOLDER);

  await page.fill('#cmp-plain', '24681357');
  for (const id of ['#cmp-ff1-out', '#cmp-ff3-out', '#cmp-ff1-time', '#cmp-ff3-time']) {
    await expect(page.locator(id)).toHaveText(PLACEHOLDER);
  }
  await expect(page.locator('#cmp-status')).not.toContainText('Both ciphertexts match');
});

test('PAN comparison retires its ciphertexts and Luhn verdicts after edits', async ({ page }) => {
  await page.goto('./');
  await page.locator('#cc-run').click();
  await expect(page.locator('#cc-status')).toHaveText('Both decryptions match the input digits. Luhn checks are shown separately.');
  await page.locator('#cc-plain').fill('4111111111111112');
  for (const id of ['cc-ff1-out', 'cc-ff3-out', 'cc-ff1-luhn', 'cc-ff3-luhn', 'cc-roundtrip']) {
    await expect(page.locator('#' + id)).toHaveText('—');
  }
  await expect(page.locator('#cc-status')).toContainText('Input changed');
  await page.locator('#cc-run').click();
  await expect(page.locator('#cc-roundtrip')).toContainText('4111111111111112');
  await page.locator('#cc-key-gen').click();
  await expect(page.locator('#cc-roundtrip')).toHaveText('—');
});

test('FF1 trace shows the correct swap and retires all evidence on edit', async ({ page }) => {
  await page.goto('./');
  await page.locator('#rounds-plain').fill('0123456789');
  await page.locator('#rounds-run').click();
  await expect(page.locator('#rounds-status')).toHaveText('Done.');
  const first = page.locator('#rounds-tbody tr').first().locator('td');
  const cells = await first.allTextContents();
  const modulus = 10n ** BigInt(cells[1]);
  const expected = ((BigInt(cells[2]) + BigInt(cells[4])) % modulus).toString().padStart(Number(cells[1]), '0');
  expect(cells[5]).toBe(expected);
  expect(cells[6]).toBe(cells[3] + ' | ' + expected);

  // NIST's FF1 sample 8 uses indices 0 through 9 and gives this ciphertext.
  await expect(page.locator('#rounds-final')).toHaveText('Ciphertext: 1001623463');
  const previous = page.locator('#feistel-prev');
  const next = page.locator('#feistel-next');
  const label = page.locator('#feistel-step-label');
  await next.focus();
  for (let round = 1; round <= 10; round++) {
    await page.keyboard.press('Enter');
    await expect(label).toHaveText(`round ${round} of 10 · index i=${round - 1} · after swap`);
  }
  await expect(next).toBeDisabled();
  await expect(previous).toBeFocused();
  await expect(page.locator('#feistel-a-val')).toHaveText('10016');
  await expect(page.locator('#feistel-b-val')).toHaveText('23463');
  for (let round = 10; round > 0; round--) await page.keyboard.press('Enter');
  await expect(label).toHaveText('initial split · A | B');
  await expect(previous).toBeDisabled();
  await expect(next).toBeFocused();
  const zoom = page.locator('#round-zoom-select');
  await zoom.selectOption('9');
  await expect(zoom.locator('option:checked')).toHaveText('Round 10 · i=9 (m=5)');
  await expect(page.locator('.round-zoom')).toContainText('Y = 0x4a9c44a6519f02fa');
  await page.locator('#feistel-play').click();
  await page.locator('#rounds-tweak').fill('01');
  await expect(page.locator('#rounds-final')).toHaveText('Ciphertext: -');
  await expect(page.locator('#rounds-tbody tr')).toHaveCount(0);
  await expect(page.locator('#rounds-table-details')).toBeHidden();
  await expect(page.locator('#feistel-play')).toBeDisabled();
  await expect(page.locator('#round-zoom-select')).toBeDisabled();
  await expect(page.locator('#feistel-a-val')).toHaveText('—');
  await expect(page.locator('#rounds-status')).toContainText('Input changed');
  await page.setViewportSize({ width: 390, height: 844 });
  const { violations } = await new AxeBuilder({ page }).include('.walkthrough')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('FF1 replay shows the initial split and ends immediately after the tenth round', async ({ page }) => {
  await page.goto('./');
  await page.clock.install();
  await page.clock.pauseAt(new Date(Date.now() + 1000));
  await page.locator('#rounds-plain').fill('0123456789');
  await page.locator('#rounds-run').click();
  await expect(page.locator('#rounds-status')).toHaveText('Done.');
  const next = page.locator('#feistel-next');
  const play = page.locator('#feistel-play');
  const label = page.locator('#feistel-step-label');
  for (let round = 1; round <= 10; round++) await next.click();
  await expect(next).toBeDisabled();

  await play.click();
  await expect(label).toHaveText('initial split · A | B');
  await expect(page.locator('#feistel-a-val')).toHaveText('01234');
  await expect(page.locator('#feistel-b-val')).toHaveText('56789');
  await expect(next).toBeEnabled();
  await page.clock.runFor(900);
  await expect(label).toHaveText('round 1 of 10 · index i=0 · after swap');
  await page.clock.runFor(8100);
  await expect(label).toHaveText('round 10 of 10 · index i=9 · after swap');
  await expect(play).toHaveText('▶ Play');
  await expect(next).toBeDisabled();
});
