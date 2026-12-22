import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('invalid comparison tweak focuses its field and describes the error', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  const panel = page.getByRole('article', { name: /FF1 vs FF3-1/ });
  const tweak = panel.getByLabel('FF3-1 tweak (hex, 14 chars)', { exact: true });
  const run = panel.getByRole('button', { name: 'Run Comparison' });
  const decimals = /^\d{18}$/;

  await run.press('Enter');
  await expect(panel.locator('#cmp-ff1-out')).toHaveText(decimals);
  await expect(panel.locator('#cmp-ff3-out')).toHaveText(decimals);

  for (const invalid of ['001122', '0123456789abcz']) {
    await tweak.fill(invalid);
    await run.press('Enter');
    await expect(tweak).toBeFocused();
    await expect(tweak).toHaveAttribute('aria-invalid', 'true');
    await expect(tweak).toHaveAccessibleDescription('FF3-1 tweak must be exactly 14 hex chars (56 bits).');
    for (const id of ['cmp-ff1-out', 'cmp-ff3-out', 'cmp-ff1-time', 'cmp-ff3-time']) {
      await expect(panel.locator('#' + id)).toHaveText('-');
    }
  }

  const audit = await new AxeBuilder({ page })
    .include('article:has(#panel3-heading)')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  expect(audit.violations).toEqual([]);

  await tweak.fill('0123456789abcd');
  await expect(tweak).not.toHaveAttribute('aria-invalid');
  await expect(tweak).not.toHaveAttribute('aria-describedby');
  await run.press('Enter');
  await expect(run).toBeFocused();
  await expect(panel.locator('#cmp-ff1-out')).toHaveText(decimals);
  await expect(panel.locator('#cmp-ff3-out')).toHaveText(decimals);
});
