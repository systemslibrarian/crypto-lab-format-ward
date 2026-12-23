import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** Three exhibits also point at papers from inside their own panel: the format re-identification
 * panel, the swap-or-not contrast and the Challenge card. They name each paper by its catalog id
 * in the Further reading list, with the short name and the sentence the panel shows. */
const SHORT_NAMES: Readonly<Record<string, string>> = {
  CL393: 'Hoang, Tessaro and Trieu (CRYPTO 2018)',
  'EP2021-0815': 'Beyne (CRYPTO 2021)',
  CL090: 'Boesgaard and Larsen (ePrint 2026/993)',
  CL394: 'Bellare, Hoang and Tessaro (CCS 2016)',
  CL16264: 'Hoang, Morris and Rogaway (CRYPTO 2012)',
  'EP2019-0244': 'Hoang, Miller and Trieu (EUROCRYPT 2019)',
};

export const EXHIBIT_NOTES = {
  'shape-leakage': [
    { paper: 'CL090', why: 'Sections 3.1–3.2 analyze how format and auxiliary information can narrow records without decrypting them; the lab uses an invented roster rather than importing the paper’s empirical rates.' },
  ],
  'swap-or-not-contrast': [
    { paper: 'CL393', why: 'Sections 3–5 give multi-target attacks on small-domain Feistel FPE and the query/round limits summarized in this contrast.' },
    { paper: 'EP2021-0815', why: 'Sections 3–5 derive linear distinguishers for FF3-1 and make clear that a result on a tiny classroom domain is parameter-specific.' },
    { paper: 'CL16264', why: 'Figure 1 defines swap-or-not, and Theorem 4 supplies the per-tweak security bound recomputed by the table.' },
    { paper: 'EP2019-0244', why: 'Sections 3–5 develop FF3 slide attacks at larger domains; the page lists them as work this toy browser experiment cannot reproduce.' },
  ],
  challenge: [
    { paper: 'CL394', why: 'Sections 4–5 define the chosen-tweak message-recovery game and Left-Half Recovery vote implemented by the four exercises.' },
    { paper: 'CL16264', why: 'Figure 1 and Theorem 4 define the independent contrast construction and its bound.' },
  ],
} as const;

function paperFromList(catalogId: string): ReadingPaper {
  const record = READING_LIST.find((entry) => entry.catalogId === catalogId);
  const short = SHORT_NAMES[catalogId];
  if (!record || !short) throw new Error(`An exhibit cites ${catalogId}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: catalogId,
    checkedUtc: `${record.checkedUtc}T00:00:00Z`,
  };
}

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((id) => [id, paperFromList(id)])),
  exhibits: EXHIBIT_NOTES,
  labels: {},
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

const escapeHtml = (value: string): string => value.replace(/[&<>"']/g, character => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[character]!);

/** Existing non-Challenge exhibit panels consume the same shared card-note
 * renderer, then add only their host paragraph markup. */
export function readingNoteMarkup(id: keyof typeof EXHIBIT_NOTES): string {
  const card = withReading(id, { construction: '', game: '', budget: '', predict: '' });
  const notes = card.notes ?? [];
  const links = card.links ?? [];
  return notes.map((note, index) => {
    const link = links[index];
    return `${escapeHtml(note)}${link ? ` <a href="${escapeHtml(link.href)}">${escapeHtml(link.label)}</a>` : ''}`;
  }).join(' ');
}
