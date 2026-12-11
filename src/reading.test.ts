import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { CHALLENGE_RELEASE, readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments';
import { READING_DATA } from './reading.ts';

const pageSources = [
  readFileSync('src/ui.ts', 'utf8'),
  readFileSync('src/reidentification-ui.ts', 'utf8'),
  readFileSync('src/swap-or-not-panel.ts', 'utf8'),
  readFileSync('src/main.ts', 'utf8'),
].join('\n');
const readme = readFileSync('README.md', 'utf8');
const worksheet = readFileSync('docs/attack-challenge.md', 'utf8');

const expectedDois = [
  '10.6028/nist.sp.800-38g',
  '10.1007/978-3-319-63715-0_23',
  '10.1007/978-3-319-96884-1_8',
  '10.1007/978-3-030-84242-0_3',
  '10.1145/2976749.2978390',
  '10.1007/978-3-642-32009-5_1',
  '10.1007/978-3-030-17656-3_4',
];

describe('Further reading data', () => {
  it('pins the reviewed source set and shared renderer release in data order', () => {
    const entries = readingEntries(READING_DATA);
    expect(entries.flatMap(({ paper }) => paper.doi ? [paper.doi] : [])).toEqual(expectedDois);
    expect(entries.flatMap(({ paper }) => paper.url ? [paper.url] : [])).toEqual(['https://eprint.iacr.org/2026/993']);
    const markup = renderReadingSection(READING_DATA);
    expect(markup).toContain(`data-component-release="${CHALLENGE_RELEASE}"`);
    let previous = -1;
    for (const { paper } of entries) {
      const marker = paper.doi ? `doi:${paper.doi}` : paper.url!;
      const position = markup.indexOf(marker);
      expect(position).toBeGreaterThan(previous);
      previous = position;
    }
  });

  it('names real exhibit ids and keeps Challenge notes free of decimal fractions', () => {
    for (const id of Object.keys(READING_DATA.exhibits)) {
      expect(pageSources, id).toContain(id);
    }
    for (const entry of READING_DATA.exhibits.challenge) {
      expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
    }
  });

  it('keeps the README and worksheet on the same pinned source list', () => {
    for (const { paper } of readingEntries(READING_DATA)) {
      const marker = paper.doi ? `doi:${paper.doi}` : paper.url!;
      expect(readme).toContain(marker);
      expect(worksheet).toContain(marker);
    }
    expect(worksheet.trimEnd().endsWith('[doi:10.1007/978-3-030-17656-3_4](https://doi.org/10.1007/978-3-030-17656-3_4).')).toBe(true);
  });
});
