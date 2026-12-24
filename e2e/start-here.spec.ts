import AxeBuilder from '@axe-core/playwright';
import { settle } from './gate';
import { expect, test } from '@playwright/test';

test('checksum badges describe each value and retire when the input changes', async ({ page }) => {
  await page.goto('./');
  const input = page.locator('#start-plain');
  const run = page.locator('#start-run');
  const output = page.locator('#start-cipher-out');
  await input.fill('0000000000000008');
  await run.press('Enter');
  await expect(output).toHaveText('3092148360819288');
  await expect(page.locator('#start-luhn-badge')).toHaveText('Plaintext fails Luhn; ciphertext passes Luhn');
  await expect(page.locator('#start-luhn-badge')).toHaveClass(/shape-idle/);
  await expect(page.locator('#start-luhn-scope')).toContainText('a pass gives no evidence that a payment account exists');
  await expect(page.locator('#start-shape-badge')).toHaveClass(/shape-ok/);
  await input.fill('abc');
  await expect(output).toHaveText('—');
  await run.press('Enter');
  await expect(page.locator('#start-status')).toContainText('Enter exactly 16 digits');
  await expect(input).toBeFocused();
  await expect(input).toHaveAttribute('aria-invalid', 'true');
  await expect(input).toHaveAccessibleDescription(/Enter exactly 16 digits/);
  await expect(output).toHaveText('—');
  await expect(page.locator('#start-luhn-badge')).toHaveClass(/shape-idle/);
  await expect(page.locator('#start-luhn-badge')).toHaveText('Luhn not checked');
  await expect(page.locator('#start-shape-badge')).toHaveText('Shape not checked');
  await settle(page);
  const scan = await new AxeBuilder({ page }).include('.start-here')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await input.fill('4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1');
  await expect(input).not.toHaveAttribute('aria-invalid');
  await page.evaluate(() => {
    const importKey = crypto.subtle.importKey;
    crypto.subtle.importKey = () => {
      crypto.subtle.importKey = importKey;
      return Promise.reject(new Error('Classroom encryption unavailable'));
    };
  });
  await run.press('Enter');
  await expect(page.locator('#start-status')).toContainText('No ciphertext was produced');
  await expect(output).toHaveText('—');
  await expect(run).toBeFocused();
  await run.press('Enter');
  await expect(page.locator('#start-plain-out')).toHaveText('4111111111111111');
  await expect(output).toHaveText(/^\d{16}$/);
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
  await expect(scope).toContainText('each three-digit half has 1,000 values');
  await expect(scope).toContainText('A round count alone gives no security estimate');
  await expect(scope.getByRole('link', { name: /NIST.s 2017 note/ })).toHaveAttribute(
    'href', 'https://csrc.nist.gov/News/2017/Recent-Cryptanalysis-of-FF3',
  );
  const { violations } = await new AxeBuilder({ page }).include('#mode-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});

test('the historical comparison identifies the draft and scopes its evidence', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const scope = page.locator('#mode-scope');
  const comparison = page.locator('[aria-labelledby="panel3-heading"]');
  await expect(scope).toContainText('A query count alone gives no elapsed time');
  await expect(scope).toContainText('Repeated plaintext and associated data', { ignoreCase: true });
  await expect(scope.getByRole('link', { name: 'SP 800-38G', exact: true })).toHaveAttribute(
    'href', 'https://csrc.nist.gov/pubs/sp/800/38/g/upd1/final',
  );
  await expect(comparison).toContainText('The 2025 second public draft retains FF1');
  await expect(comparison).toContainText('The 2016 final recommendation specifies FF1 and the original FF3');
  await expect(comparison).toContainText('That checks format preservation for this input.');
  await expect(comparison.locator('#cmp-timing-scope')).toContainText('Each time is one encryption in this browser');
  await expect(comparison.locator('#cmp-timing-scope')).toContainText('repeated measurements under controlled conditions');
  await expect(page.locator('#attack-output')).toBeHidden();

  await page.locator('#cmp-plain').fill('000001');
  await page.locator('#cmp-run').click();
  await expect(page.locator('#cmp-ff1-out')).toHaveText(/^\d{6}$/);
  await expect(page.locator('#cmp-ff3-out')).toHaveText(/^\d{6}$/);
  await expect(page.locator('#cmp-ff1-time')).toHaveText(/^\d+\.\d{2} ms$/);
  await expect(page.locator('#cmp-ff3-time')).toHaveText(/^\d+\.\d{2} ms$/);
  await page.locator('#cmp-plain').fill('00001');
  await expect(page.locator('#cmp-ff1-out')).toHaveText('-');
  await expect(page.locator('#cmp-ff3-out')).toHaveText('-');
  await expect(page.locator('#cmp-ff1-time')).toHaveText('-');
  await expect(page.locator('#cmp-ff3-time')).toHaveText('-');
  await page.locator('#cmp-run').click();
  await expect(page.locator('#cmp-status')).toHaveText('Enter 6–56 decimal digits for this comparison.');
  const plaintext = page.locator('#cmp-plain');
  await expect(plaintext).toBeFocused();
  await expect(plaintext).toHaveAttribute('aria-invalid', 'true');
  await expect(plaintext).toHaveAccessibleDescription(/upper limit comes from historical FF3-1/);

  const upperBoundary = '0123456789'.repeat(5) + '012345';
  await plaintext.fill(upperBoundary);
  await expect(plaintext).not.toHaveAttribute('aria-invalid');
  await page.locator('#cmp-run').press('Enter');
  await expect(page.locator('#cmp-ff1-out')).toHaveText(/^\d{56}$/);
  await expect(page.locator('#cmp-ff3-out')).toHaveText(/^\d{56}$/);
  const result = comparison.getByRole('region', { name: 'Format comparison results' });
  await expect(page.locator('#cmp-status')).toHaveText('Both ciphertexts match the input format of 56 decimal digits.');
  await expect(result.locator('[aria-live], [role="status"], output')).toHaveCount(0);
  await plaintext.fill(upperBoundary + '6');
  await page.locator('#cmp-run').press('Enter');
  await expect(plaintext).toBeFocused();
  await expect(plaintext).toHaveAttribute('aria-invalid', 'true');
  await expect(page.locator('#cmp-ff1-out')).toHaveText('-');
  await expect(page.locator('#cmp-ff3-out')).toHaveText('-');
  await settle(page);
  const { violations } = await new AxeBuilder({ page }).include('#mode-scope').include('[aria-labelledby="panel3-heading"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});


test('the on-ramp identifies its fixed example tweak and repeats deterministically', async ({ page }) => {
  await page.goto('./');
  const tweak = page.locator('#start-tweak-toggle');
  const output = page.locator('#start-cipher-out');
  const run = page.locator('#start-run');
  await expect(tweak).toHaveAccessibleName(/fixed example tweak/);
  await tweak.check();
  await expect(output).toHaveText('—');
  await run.click();
  await expect(page.locator('#start-status')).toContainText('fixed example tweak');
  await expect(output).toHaveText(/^[0-9]{16}$/);
  const first = await output.textContent();
  await tweak.uncheck();
  await expect(output).toHaveText(/^[0-9]{16}$/);
  await expect(page.locator('#start-cipher-annot')).not.toContainText('tweak on');
  await tweak.check();
  await expect(output).toHaveText(first!);
  await page.locator('#start-plain').fill('0000000000000008');
  await expect(output).toHaveText('—');
  await tweak.uncheck();
  await expect(page.locator('#start-status')).toHaveText('Input changed. Press Encrypt to check it.');
  await expect(output).toHaveText('—');
  await run.click();
  await expect(output).toHaveText('3092148360819288');
});

test('the first Encrypt control keeps keyboard focus through a failed request and retry', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  await expect(page.locator('#vector-status')).toContainText('smoke check passed');
  await page.locator('#start-plain').fill('0000000000000008');
  await page.evaluate(() => {
    const importKey = crypto.subtle.importKey.bind(crypto.subtle);
    crypto.subtle.importKey = async (...args: Parameters<SubtleCrypto['importKey']>) => {
      const count = Number(document.body.dataset.startImportCalls ?? 0) + 1;
      document.body.dataset.startImportCalls = String(count);
      if (count === 1) {
        await new Promise<void>((resolve) => {
          document.addEventListener('finish-start-import', () => resolve(), { once: true });
        });
        throw new Error('Classroom key could not be loaded');
      }
      return importKey(...args);
    };
  });
  const encrypt = page.locator('#start-run');
  const status = page.locator('#start-status');
  const output = page.locator('#start-cipher-out');
  await encrypt.press('Enter');
  await expect(page.locator('body')).toHaveAttribute('data-start-import-calls', '1');
  await expect(status).toHaveText('Running…');
  await expect(encrypt).toBeFocused();
  await expect(encrypt).toHaveAttribute('aria-busy', 'true');
  await page.keyboard.press('Space');
  await expect(page.locator('body')).toHaveAttribute('data-start-import-calls', '1');
  await expect(output).toHaveText('—');
  await page.evaluate(() => document.dispatchEvent(new Event('finish-start-import')));
  await expect(status).toHaveText('Encryption did not finish. No ciphertext was produced. Try Encrypt again.');
  await expect(encrypt).toBeFocused();
  await expect(encrypt).toBeEnabled();
  await page.keyboard.press('Enter');
  await expect(output).toHaveText('3092148360819288');
  await expect(encrypt).toBeFocused();
  await expect(page.locator('body')).toHaveAttribute('data-start-import-calls', '2');
  await settle(page);
  const { violations } = await new AxeBuilder({ page }).include('#start-run').include('#start-status')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
});
