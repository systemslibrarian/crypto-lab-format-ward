import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { boot, NARROW, scan } from './gate';

/**
 * The message-recovery challenge, driven the way a student drives it: a real
 * program in the isolated runner against the page's own challengers. Success
 * counts are checked with bounds that a correct program misses with
 * probability below about 10^-4 (binomial at the predicted rate).
 */

async function select(page: Page, id: string): Promise<void> {
  await page.locator('#student-exercise').selectOption(id);
}
async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}
async function runBatch(page: Page, trials: number): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 120_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('message-recovery challenge', () => {
  test.setTimeout(240_000);

  test('the worked FF3-1 program recovers the target; the same code fails against the controls', async ({ page }) => {
    const errors: string[] = [];
    page.on('pageerror', (error) => errors.push(error.message));
    await boot(page, 'dark');
    await select(page, 'mr-ff3-1');
    await loadWorked(page);
    await expect(page.locator('#student-reference-values')).toContainText('0.951');
    // Predicted 0.951: 10 games with 6 or fewer wins has probability ~1e-4.
    expect(await runBatch(page, 10)).toBeGreaterThanOrEqual(7);
    await expect(page.locator('#student-trace .student-query')).toHaveCount(1);
    await expect(page.locator('iframe[sandbox="allow-scripts"]')).toHaveCount(0);

    const download = page.waitForEvent('download');
    await page.locator('#student-export').click();
    const path = await (await download).path();
    if (!path) throw new Error('Export did not create a local download.');
    const report = JSON.parse(await readFile(path, 'utf8'));
    expect(report.counts).toMatchObject({ completed: 10, errors: 0 });
    expect(report.lastGame.queries).toHaveLength(1);

    // Same code, ideal-cipher control: predicted 1/3; 15+ of 20 has probability ~1e-4.
    const source = await page.locator('#student-code').inputValue();
    await select(page, 'mr-random-permutation');
    await page.locator('#student-code').fill(source);
    expect(await runBatch(page, 20)).toBeLessThanOrEqual(14);
    await select(page, 'mr-swap-or-not');
    await page.locator('#student-code').fill(source);
    expect(await runBatch(page, 20)).toBeLessThanOrEqual(14);
    expect(errors).toEqual([]);
  });

  test('invalid calls and answers abort the batch instead of counting as losses', async ({ page }) => {
    await boot(page, 'dark');
    await select(page, 'mr-ff3-1');
    for (const code of [
      'async function attack(oracle) { await oracle.examples(4); try { await oracle.examples(4); } catch {} return 0; }',
      'async function attack(oracle) { try { await oracle.examples(8193); } catch {} return 0; }',
      'async function attack(oracle) { await oracle.examples(4); return 16; }',
      'async function attack(oracle) { await oracle.examples(4); return "5"; }',
    ]) {
      await page.locator('#student-code').fill(code);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
      await expect(page.locator('#student-completed')).toHaveText('0');
      await expect(page.locator('#student-errors')).toHaveText('1');
      await expect(page.locator('#student-export')).toBeDisabled();
    }
  });

  test('the swap-or-not table is computed and fades to 4/15 by 108 rounds', async ({ page }) => {
    await boot(page, 'dark');
    await page.locator('#son-run').click();
    await expect(page.locator('#son-status')).toHaveText('Computed 8 rows from exact distributions.', { timeout: 60_000 });
    const last = page.locator('#son-body tr').last();
    await expect(last.locator('th')).toHaveText('108');
    await expect(last.locator('td').nth(0)).toHaveText('0.2667');
    await expect(last.locator('td').nth(1)).toHaveText('0.2667');
    await expect(page.locator('#son-body tr').first().locator('td').nth(0)).toHaveText('0.5625');
  });

  for (const viewport of [{ width: 1280, height: 900 }, NARROW]) {
    test(`challenge states pass the lab's accessibility gate at ${viewport.width}px`, async ({ page }) => {
      await page.setViewportSize(viewport);
      await boot(page, 'dark');
      await page.locator('#attack-challenge').scrollIntoViewIfNeeded();
      // The page's own global control styles must not break the runner's layout:
      // the code label keeps a readable width and no control sits on top of it.
      const label = await page.locator('#student-code-label').boundingBox();
      const reset = await page.locator('#student-reset').boundingBox();
      if (!label || !reset) throw new Error('code label or reset button not rendered');
      expect(label.width).toBeGreaterThan(150);
      const overlap = label.x < reset.x + reset.width && reset.x < label.x + label.width && label.y < reset.y + reset.height && reset.y < label.y + label.height;
      expect(overlap, 'Restore starter overlaps the code label').toBe(false);
      await scan(page, 'challenge ready');
      await select(page, 'mr-feistel-ideal');
      await loadWorked(page);
      await page.locator('#student-step').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step');
      await scan(page, 'worked warm-up, one committed game');
      await page.locator('#student-code').fill('async function attack(oracle) { await oracle.examples(0); return 0; }');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
      await scan(page, 'oracle error');
      await page.locator('#son-run').click();
      await expect(page.locator('#son-status')).toHaveText('Computed 8 rows from exact distributions.', { timeout: 60_000 });
      await scan(page, 'swap-or-not table');
    });
  }
});
