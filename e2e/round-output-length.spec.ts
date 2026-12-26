import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('FF1 round output explains when R is shortened, kept or extended', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('./');
  const input = page.locator('#rounds-plain');
  const trace = page.locator('#rounds-run');
  const output = page.locator('#round-zoom-body');
  // Round zero using the default key and tweak. The byte strings are computed
  // independently from NIST SP 800-38G Rev. 1 (2pd), Algorithm 5, steps 6ii–iv.
  const examples = [
    { length: 10, note: 'Take the first 8 bytes of R', hex: '7eea33212f2adb1a' },
    { length: 56, note: 'Use all 16 bytes of R', hex: '8a4c22a421072022c6e1b038542f7ca0' },
    {
      length: 58,
      note: 'Append AES blocks to R, then take the first 20 bytes',
      hex: '6ad3f5c03eee5cc495528920189d3d07d22752d7',
    },
  ];
  for (const example of examples) {
    await input.fill('0123456789'.repeat(6).slice(0, example.length));
    await trace.press('Enter');
    await expect(page.locator('#rounds-status')).toHaveText('Done.');
    await expect(output).toContainText(example.note);
    await expect(output).toContainText('Y = 0x' + example.hex);
  }
  const { violations } = await new AxeBuilder({ page }).include('.round-zoom')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(violations).toEqual([]);
  await input.fill('123456');
  await expect(output).toBeEmpty();
});
