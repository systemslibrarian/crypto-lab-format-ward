import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('ordinary exhibit links focus their destinations and preserve browser history', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const navigation = page.getByRole('navigation', { name: 'Exhibits' });
  for (const id of ['mode-scope', 'start-here', 'use-case-panels', 'feistel-walkthrough', 'failure-lab']) {
    const link = navigation.locator(`a[href="#${id}"]`);
    await link.focus();
    await link.press('Enter');
    await expect(page).toHaveURL(new RegExp(`#${id}$`));
    await expect(page.locator(`#${id}`)).toBeFocused({ timeout: 1200 });
    await page.goBack();
    await expect(page).toHaveURL(/\/$/);
  }
});

test('keyboard navigation from Start here reaches the first input', async ({ page }) => {
  await page.goto('./');
  const link = page.locator('.exhibit-strip-item[href="#start-here"]');
  await link.focus();
  await link.press('Enter');
  await expect(page.locator('#start-here')).toBeFocused({ timeout: 1200 });
  await page.keyboard.press('Tab');
  await expect(page.locator('#start-here input').first()).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('.exhibit-strip').include('#start-here')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
