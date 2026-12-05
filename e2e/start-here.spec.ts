import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('checksum badges describe each value and retire when the input changes', async ({ page }) => {
  await page.goto('./');
  const input = page.locator('#start-plain');
  const run = page.locator('#start-run');
  const output = page.locator('#start-cipher-out');
  await input.fill('0000000000000008');
  await run.click();
  await expect(output).toHaveText('3092148360819288');
  await expect(page.locator('#start-luhn-badge')).toHaveText('Plaintext fails Luhn; ciphertext passes Luhn');
  await input.fill('abc');
  await expect(output).toHaveText('—');
  await run.click();
  await expect(page.locator('#start-status')).toContainText('Enter exactly 16 digits');
  await expect(output).toHaveText('—');
  await expect(page.locator('#start-luhn-badge')).toHaveClass(/shape-idle/);
});

test('custom alphabet counts emoji as symbols and the card panel rejects letters', async ({ page }) => {
  await page.goto('.');
  const message = '😀😁'.repeat(10);
  await page.locator('#custom-alphabet').fill('😀😁');
  await page.locator('#custom-plain').fill(message);
  await page.locator('#custom-run').click();
  await expect(page.locator('#custom-back')).toHaveText(message);
  await expect(page.locator('#custom-len')).toHaveText('20');
  await page.locator('#cc-plain').fill('4111-1111 1111-1111');
  await page.locator('#cc-run').click();
  await expect(page.locator('#cc-ff1-out')).toHaveText(/^[0-9]{16}$/);
  await page.locator('#cc-plain').fill('4111x1111 1111 1111');
  await page.locator('#cc-run').click();
  await expect(page.locator('#cc-ff1-out')).toHaveText('—');
});

test('the comparison describes the domain minimum as a parameter floor', async ({ page }) => {
  await page.goto('.');
  await expect(page.getByText('minimum is a parameter floor, not a security guarantee.', { exact: false })).toBeAttached();
});

test('the paper attack and browser codebook keep distinct models', async ({ page }) => {
  await page.goto('./#attack-heading');
  const boundary = page.locator('#htt-boundary');
  for (const text of ['multi-target known-plaintext', 'many known tweaks', '8-bit strings', 'two decimal digits', 'not the fixed-tweak enumeration', 'not establish one million as a sharp security threshold', 'limiting the guesses']) {
    await expect(boundary).toContainText(text);
  }
  await expect(page.getByText("within this demo's 100,000-query run budget", { exact: false })).toBeAttached();
});

test('the scope separates retained FF1 from a security guarantee', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  await expect(page.locator('.cl-hero-desc')).toContainText('stay within the chosen alphabet');
  const scope = page.locator('#mode-scope');
  await expect(scope).toContainText('FF1 still has small-domain security limits.');
  await expect(scope.getByRole('link', { name: /NIST.s 2017 note/ })).toHaveAttribute(
    'href', 'https://csrc.nist.gov/News/2017/Recent-Cryptanalysis-of-FF3',
  );
  const { violations } = await new AxeBuilder({ page }).include('#mode-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
