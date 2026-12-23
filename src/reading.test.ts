import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { EXHIBIT_NOTES, READING_LIST, readingNoteMarkup, withReading } from './reading.ts';

const pageSources = [
  readFileSync('src/ui.ts', 'utf8'),
  readFileSync('src/reidentification-ui.ts', 'utf8'),
  readFileSync('src/swap-or-not-panel.ts', 'utf8'),
  readFileSync('src/main.ts', 'utf8'),
].join('\n');
const readme = readFileSync('README.md', 'utf8');
const page = readFileSync('index.html', 'utf8');
const worksheet = readFileSync('docs/attack-challenge.md', 'utf8');

const expectedDois = [
  '10.1007/978-3-642-05445-7_19',
  '10.6028/nist.sp.800-38g',
  '10.1007/978-3-319-63715-0_23',
  '10.1007/978-3-319-96884-1_8',
  '10.1007/978-3-030-84242-0_3',
  '10.1145/2976749.2978390',
  '10.1007/978-3-642-32009-5_1',
  '10.1007/978-3-030-17656-3_4',
];

/** The Challenge worksheet's own Further reading: the list as it stood before the 2026-12-23
 * pass added the format-preserving encryption paper to the page. */
const worksheetSources = [
  'doi:10.6028/nist.sp.800-38g',
  'doi:10.1007/978-3-319-63715-0_23',
  'doi:10.1007/978-3-319-96884-1_8',
  'doi:10.1007/978-3-030-84242-0_3',
  'https://eprint.iacr.org/2026/993',
  'doi:10.1145/2976749.2978390',
  'doi:10.1007/978-3-642-32009-5_1',
  'doi:10.1007/978-3-030-17656-3_4',
];

const marker = (entry: (typeof READING_LIST)[number]): string => entry.doi ? `doi:${entry.doi}` : entry.officialSource!;

describe('Further reading data', () => {
  it('pins the reviewed source set in data order, on the page and in the README', () => {
    expect(READING_LIST.flatMap(({ doi }) => doi ? [doi] : [])).toEqual(expectedDois);
    expect(READING_LIST.flatMap(({ officialSource }) => officialSource ? [officialSource] : [])).toEqual(['https://eprint.iacr.org/2026/993']);
    for (const text of [page, readme]) {
      const start = text.indexOf('<!-- BEGIN GENERATED FURTHER READING -->');
      const end = text.indexOf('<!-- END GENERATED FURTHER READING -->');
      expect(start).toBeGreaterThan(-1);
      const block = text.slice(start, end);
      let previous = -1;
      for (const entry of READING_LIST) {
        const position = block.indexOf(marker(entry));
        expect(position, marker(entry)).toBeGreaterThan(previous);
        previous = position;
      }
    }
  });

  it('names real exhibit ids and keeps Challenge notes free of decimal fractions', () => {
    for (const id of Object.keys(EXHIBIT_NOTES)) {
      expect(pageSources, id).toContain(id);
    }
    for (const entry of EXHIBIT_NOTES.challenge) {
      expect(entry.why).not.toMatch(/\b\d+\.\d+\b/);
    }
  });

  it('draws every exhibit note from a paper in the Further reading list', () => {
    for (const [id, entries] of Object.entries(EXHIBIT_NOTES)) {
      for (const { paper } of entries) {
        const record = READING_LIST.find((entry) => entry.catalogId === paper);
        expect(record, `${id} cites ${paper}`).toBeDefined();
        expect(readingNoteMarkup(id as keyof typeof EXHIBIT_NOTES)).toContain(record!.citation.replace(/\.$/, ''));
      }
    }
    const card = withReading('challenge', { construction: '', game: '', budget: '', predict: '' });
    expect(card.links?.map(({ href }) => href)).toEqual([
      'https://doi.org/10.1145/2976749.2978390',
      'https://doi.org/10.1007/978-3-642-32009-5_1',
    ]);
  });

  it('keeps the worksheet on its pinned source list, which the page list still holds', () => {
    let previous = -1;
    for (const source of worksheetSources) {
      expect(worksheet).toContain(source);
      expect(readme).toContain(source);
      const position = READING_LIST.findIndex((entry) => marker(entry) === source);
      expect(position, source).toBeGreaterThan(previous);
      previous = position;
    }
    expect(worksheet.trimEnd().endsWith('[doi:10.1007/978-3-030-17656-3_4](https://doi.org/10.1007/978-3-030-17656-3_4).')).toBe(true);
  });
});
