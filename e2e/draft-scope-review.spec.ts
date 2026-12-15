import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('the cited six-digit estimate remains separate from the selected classroom domain', async ({ page }) => {
  await page.goto('./');
  const domain = page.getByLabel('Domain: number of decimal digits (radix 10)');
  const comparison = page.locator('.attack-feasibility');
  const estimate = comparison.locator('#feas-beyne');
  await expect(comparison).toContainText('FF3-1 distinguisher for six decimal digits');
  await expect(estimate).toContainText('distinguishing advantage of at least 0.1');
  await expect(estimate).toContainText('Published estimate only');
  await expect(comparison.locator('#feas-codebook')).toContainText('10,000 queries');
  const publishedEstimate = await estimate.innerText();
  await domain.selectOption('3');
  await expect(comparison.locator('#feas-codebook')).toContainText('1,000 queries');
  await expect(estimate).toHaveText(publishedEstimate);
  await expect(page.locator('#attack-status')).toHaveText('Idle.');
});

test('historical and ZIP guidance distinguish domain size from a security verdict', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./');
  const references = page.getByRole('region', { name: 'References and verification status' });
  await expect(references).toContainText('The second public draft retains FF1 and drops FF3 and FF3-1');
  await expect(references).toContainText('one million values is a parameter floor');
  const mask = page.getByRole('article', { name: /SSN \/ Phone \/ Postal Code/ });
  await expect(mask).toContainText('2025 second public draft');
  await expect(mask).toContainText('Fixed padding still represents at most 100,000 distinct ZIP strings.');
  await mask.getByLabel('Format', { exact: true }).selectOption('ssn');
  await mask.getByLabel('Value').fill('000-00-0001');
  await mask.getByRole('button', { name: 'Encrypt + Decrypt' }).press('Enter');
  await expect(page.locator('#mask-back')).toHaveText('000-00-0001');
  await mask.getByLabel('Format', { exact: true }).selectOption('zip');
  await mask.getByLabel('Value').fill('00001');
  await expect(page.locator('#mask-back')).toHaveText('-');
  await mask.getByRole('button', { name: 'Encrypt + Decrypt' }).press('Enter');
  await expect(page.locator('#mask-status')).toContainText('10^5 is below the proposed FF1 minimum');
  await expect(page.locator('#mask-out')).toHaveText('-');

  const report = await new AxeBuilder({ page }).include('article:has(#panel2-heading)')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(report.violations).toEqual([]);
});

test('the comparison names distinct FF3 and FF3-1 findings and the draft decision', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const table = page.getByRole('table', { name: 'Security comparison of FF1, FF3 and FF3-1' });
  const result = (scheme: string) => table.getByRole('row').filter({
    has: page.getByRole('cell', { name: scheme, exact: true })
  });
  await expect(table.getByRole('columnheader', { name: '2025 revision draft' })).toBeVisible();
  await expect(result('FF1').getByRole('cell', { name: 'Retained', exact: true })).toBeVisible();
  await expect(result('FF3').getByRole('cell', { name: 'Dropped', exact: true })).toBeVisible();
  await expect(result('FF3-1').getByRole('cell', { name: 'Dropped', exact: true })).toBeVisible();
  await expect(result('FF3')).toContainText('Message recovery');
  await expect(result('FF3-1')).toContainText('distinguishes');
  await expect(result('FF3-1')).toContainText('partial message recovery as a separate result');
  await expect(page.locator('#cmp-status')).toHaveText('Idle.');
  const audit = await new AxeBuilder({ page }).include('[aria-label="Security comparison table"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);
});
