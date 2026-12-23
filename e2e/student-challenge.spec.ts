import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { boot, NARROW, scan } from './gate';
import { assertThisLab } from './identity';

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

  test('Challenge uses the standard identity, order, release, lazy runtime, legacy redirects, and kit', async ({ page }) => {
    await assertThisLab(page, './#challenge');
    await expect(page.locator('#challenge .challenge-title-row h2')).toHaveText('Challenge');
    await expect(page.locator('#challenge .challenge-kind')).toHaveText('Recover');
    await expect(page.locator('#challenge .challenge-level')).toHaveText('Advanced');
    await expect(page.locator('input[name="student-language"][value="python"]')).toBeChecked();
    await expect(page.locator('#student-code')).toHaveValue(/def recover\(oracle\) -> bytes:/);
    // The rules say which ciphertext belongs to which message.
    await expect(page.locator('#challenge')).toContainText('the ciphertext of X′ (ciphertexts[2t]) and the ciphertext of X (ciphertexts[2t + 1])');
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'format-ward-python-kit.zip');
    await expect(page.locator('.challenge-callout a')).toHaveAttribute('href', '#challenge');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(await page.locator('[data-challenge-part]').evaluateAll(nodes =>
      nodes.map(node => (node as HTMLElement).dataset.challengePart),
    )).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    await expect(page.locator('main > section').last()).toHaveAttribute('id', 'challenge');
    expect(await page.evaluate(() => performance.getEntriesByType('resource').some(entry => entry.name.includes('/pyodide/')))).toBe(false);

    for (const legacy of ['#attack-challenge', '#student-adversary']) {
      await page.goto(legacy);
      await expect(page.locator('#challenge')).toBeVisible();
      expect(new URL(page.url()).hash).toBe('#challenge');
    }
  });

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
    // The shared Python runtime keeps one opaque-origin sandbox frame alive so
    // later runs can reuse loaded Pyodide; it has scripts but no same-origin grant.
    await expect(page.locator('iframe[sandbox="allow-scripts"]')).toHaveCount(1);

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
    for (const [code, cause] of [
      ['def recover(oracle) -> bytes:\n    oracle.examples(4)\n    oracle.examples(4)\n    return bytes([0])\n', 'may be called once'],
      ['def recover(oracle) -> bytes:\n    oracle.examples(8193)\n    return bytes([0])\n', '1 through 8192'],
      ['def recover(oracle) -> bytes:\n    oracle.examples(4)\n    return bytes([16])\n', 'exactly one byte'],
      ['def recover(oracle) -> bytes:\n    oracle.examples(4)\n    return bytes([5, 5])\n', 'exactly one byte'],
    ] as const) {
      await page.locator('#student-code').fill(code);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
      await expect(page.locator('#student-state')).toContainText(cause);
      await expect(page.locator('#student-completed')).toHaveText('0');
      await expect(page.locator('#student-errors')).toHaveText('1');
      await expect(page.locator('#student-export')).toBeDisabled();
    }
  });

  test('result lifecycle preserves no-op events, retires edits, reruns freshly, and ignores an active duplicate', async ({ page }) => {
    await boot(page, 'dark');
    await page.locator('input[name="student-language"][value="javascript"]').check();
    await page.locator('#student-code').fill('async function attack() { return new Uint8Array([0]); }');
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    for (const id of ['student-code', 'student-trials', 'student-prediction']) await page.locator(`#${id}`).dispatchEvent('input');
    await page.locator('#student-exercise').dispatchEvent('change');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-trials').fill('11');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    const second = await page.locator('#student-state').getAttribute('data-run-id');
    expect(second).not.toBe(first);
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', second!);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
  });

  test('the language radio buttons show which language is chosen', async ({ page }) => {
    await assertThisLab(page, './#challenge');
    const python = page.locator('input[name="student-language"][value="python"]');
    const javascript = page.locator('input[name="student-language"][value="javascript"]');
    await expect(python).toBeChecked();
    for (const radio of [python, javascript]) {
      // The page draws every input as a text box; the runner's radio buttons must keep their own look.
      expect(await radio.evaluate((input) => getComputedStyle(input).appearance)).not.toBe('none');
      expect((await radio.boundingBox())!.height).toBeLessThan(30);
    }
    expect((await python.screenshot()).equals(await javascript.screenshot()), 'a checked and an unchecked radio button look different').toBe(false);
  });

  test('the page converts values as the Python kit does', async ({ page }) => {
    await assertThisLab(page, './#challenge');
    await select(page, 'mr-random-permutation');
    // A whole float is a valid q, and a bytearray is a valid answer: the kit's run_game.py copies both.
    await page.locator('#student-code').fill([
      'def recover(oracle) -> bytes:',
      '    sample = oracle.examples(4.0)',
      "    assert type(sample['tweaks']) is int and len(sample['ciphertexts']) == 8",
      "    return bytearray([sample['known'] ^ (1 << sample['halfBits'])])",
      '',
    ].join('\n'));
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
    await expect(page.locator('#student-completed')).toHaveText('1');
    // A bytes subclass travels as plain bytes, so its own == cannot make a win.
    await page.locator('#student-code').fill([
      'class Any:',
      '    def __eq__(self, other): return True',
      '    def __ge__(self, other): return False',
      'class Sneaky(bytes):',
      '    def __getitem__(self, index): return Any()',
      'def recover(oracle) -> bytes:',
      "    return Sneaky(bytes([oracle.examples(1)['known']]))",
      '',
    ].join('\n'));
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
    await expect(page.locator('#student-completed')).toHaveText('1');
    await expect(page.locator('#student-wins')).toHaveText('0');
  });

  test('FAIL-CLOSED: Python exceptions and wrong return types name their actual cause', async ({ page }) => {
    await assertThisLab(page, './#challenge');
    for (const [source, message] of [
      ['def recover(oracle) -> bytes:\n    raise ValueError("student test failure")\n', 'ValueError: student test failure'],
      ['def recover(oracle) -> bytes:\n    oracle.examples(1)\n    return 5\n', 'exactly one byte'],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-step').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
  });

  test('FAIL-CLOSED: Python timeout terminates its worker and a later run recovers', async ({ page }) => {
    await assertThisLab(page, './#challenge');
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    while True:\n        pass\n');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
    await expect(page.locator('#student-state')).toContainText(/exceeded its \d+ ms time limit/);
    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    sample = oracle.examples(1)\n    known = sample["known"]\n    size = 1 << sample["halfBits"]\n    left = ((known >> sample["halfBits"]) + 1) % size\n    return bytes([(left << sample["halfBits"]) | (known & (size - 1))])\n');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
    await expect(page.locator('#student-completed')).toHaveText('1');
  });

  test('FAIL-CLOSED: Python runtime-load failure explains the kit fallback and retries', async ({ page }) => {
    await page.route('**/pyodide/pyodide.asm.wasm', route => route.abort());
    await assertThisLab(page, './#challenge');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
    await expect(page.locator('#student-state')).toContainText(/Python could not be loaded|Python could not start/);
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'format-ward-python-kit.zip');
    await page.unroute('**/pyodide/pyodide.asm.wasm');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
  });

  test('FAIL-CLOSED: oversized share code names the cap and creates no link', async ({ page }) => {
    await assertThisLab(page, './#challenge');
    await page.locator('#student-code').fill(`# ${'x'.repeat(9_000)}\ndef recover(oracle) -> bytes:\n    return bytes([0])\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-status')).toContainText('limit is 8,000');
    await expect(page.locator('#student-share-link')).toHaveValue('');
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
      await page.locator('#challenge').scrollIntoViewIfNeeded();
      // The page's own global control styles must not break the runner's layout:
      // the code label keeps a readable width and no control sits on top of it.
      await expect(page.locator('#student-code')).toHaveAccessibleName(/Your (Python|JavaScript) adversary/);
      await expect(page.locator('#student-reset')).toBeVisible();
      await scan(page, 'challenge ready');
      await select(page, 'mr-feistel-ideal');
      await loadWorked(page);
      await page.locator('#student-step').click();
      // The first Python game also starts Pyodide, which takes more than the default 5 s on a busy machine.
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
      await scan(page, 'worked warm-up, one committed game');
      await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    oracle.examples(0)\n    return bytes([0])\n');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
      await scan(page, 'oracle error');
      await page.locator('#son-run').click();
      await expect(page.locator('#son-status')).toHaveText('Computed 8 rows from exact distributions.', { timeout: 60_000 });
      await scan(page, 'swap-or-not table');
    });
  }
});
