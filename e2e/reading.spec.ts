import { expect, test } from '@playwright/test';
import { assertThisLab } from './identity';

const dois = [
  '10.1007/978-3-642-05445-7_19',
  '10.6028/nist.sp.800-38g',
  '10.1007/978-3-319-63715-0_23',
  '10.1007/978-3-319-96884-1_8',
  '10.1007/978-3-030-84242-0_3',
  '10.1145/2976749.2978390',
  '10.1007/978-3-642-32009-5_1',
  '10.1007/978-3-030-17656-3_4',
];

for (const theme of ['dark', 'light'] as const) {
  test(`Further reading is initially visible outside main in ${theme} theme with pinned DOI text and order`, async ({ page }) => {
    await assertThisLab(page, '.');
    await page.locator('html').evaluate((root, selected) => root.setAttribute('data-theme', selected), theme);
    const section = page.locator('#further-reading');
    await expect(section).toBeVisible();
    await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
    expect(await section.evaluate(node => node.closest('main'))).toBeNull();
    const links = section.locator('a[href^="https://doi.org/"]');
    await expect(links).toHaveCount(dois.length);
    expect(await links.evaluateAll(nodes => nodes.map(node => ({ text: node.textContent, href: (node as HTMLAnchorElement).href })))).toEqual(
      dois.map(doi => ({ text: `doi:${doi}`, href: `https://doi.org/${doi}` })),
    );
    await expect(section.locator('a[href="https://eprint.iacr.org/2026/993"]')).toHaveText('Official source (no DOI)');
  });
}

test('the old Further reading address still lands on the section, below the sticky header', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await assertThisLab(page, './#lecture-reading');
  await expect(page).toHaveURL(/#further-reading$/);
  const heading = page.locator('#further-reading').getByRole('heading', { name: 'Further reading' });
  await expect(heading).toBeInViewport();
  const header = (await page.locator('.cl-topbar').boundingBox())!;
  expect((await heading.boundingBox())!.y).toBeGreaterThanOrEqual(header.y + header.height);
});
