import {
  readingMarkdown,
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections of every saved catalog source were read before selection.
 * DOI metadata was checked against Crossref on 11 December 2026. CL090 is the
 * catalog's official ePrint copy and has no DOI. */
export const READING_DATA = {
  papers: {
    standard: {
      doi: '10.6028/nist.sp.800-38g',
      cite: 'Morris Dworkin, “Recommendation for Block Cipher Modes of Operation: Methods for Format-Preserving Encryption,” NIST Special Publication 800-38G, 2016',
      short: 'NIST SP 800-38G', library: 'CL11475', checkedUtc: '2026-12-11T00:00:00Z',
    },
    ff3Small: {
      doi: '10.1007/978-3-319-63715-0_23',
      cite: 'F. Betül Durak and Serge Vaudenay, “Breaking the FF3 Format-Preserving Encryption Standard over Small Domains,” Advances in Cryptology – CRYPTO 2017, 2017, pp. 679–707',
      short: 'Durak and Vaudenay (CRYPTO 2017)', library: 'CL285', checkedUtc: '2026-12-11T00:00:00Z',
    },
    curse: {
      doi: '10.1007/978-3-319-96884-1_8',
      cite: 'Viet Tung Hoang, Stefano Tessaro and Ni Trieu, “The Curse of Small Domains: New Attacks on Format-Preserving Encryption,” Advances in Cryptology – CRYPTO 2018, 2018, pp. 221–251',
      short: 'Hoang, Tessaro and Trieu (CRYPTO 2018)', library: 'CL393', checkedUtc: '2026-12-11T00:00:00Z',
    },
    linear: {
      doi: '10.1007/978-3-030-84242-0_3',
      cite: 'Tim Beyne, “Linear Cryptanalysis of FF3-1 and FEA,” Advances in Cryptology – CRYPTO 2021, 2021, pp. 41–69',
      short: 'Beyne (CRYPTO 2021)', library: 'EP2021-0815', checkedUtc: '2026-12-11T00:00:00Z',
    },
    privacy: {
      url: 'https://eprint.iacr.org/2026/993',
      cite: 'Martin Staal Boesgaard and Markus Juhl Larsen, “Format-Preserving Encryption Creates a Privacy Attack Surface for Re-Identification,” Cryptology ePrint Archive, Paper 2026/993, 2026',
      short: 'Boesgaard and Larsen (ePrint 2026/993)', library: 'CL090', checkedUtc: '2026-12-11T00:00:00Z',
    },
    recovery: {
      doi: '10.1145/2976749.2978390',
      cite: 'Mihir Bellare, Viet Tung Hoang and Stefano Tessaro, “Message-Recovery Attacks on Feistel-Based Format Preserving Encryption,” Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security, 2016, pp. 444–455',
      short: 'Bellare, Hoang and Tessaro (CCS 2016)', library: 'CL394', checkedUtc: '2026-12-11T00:00:00Z',
    },
    swap: {
      doi: '10.1007/978-3-642-32009-5_1',
      cite: 'Viet Tung Hoang, Ben Morris and Phillip Rogaway, “An Enciphering Scheme Based on a Card Shuffle,” Advances in Cryptology – CRYPTO 2012, 2012, pp. 1–13',
      short: 'Hoang, Morris and Rogaway (CRYPTO 2012)', library: 'CL16264', checkedUtc: '2026-12-11T00:00:00Z',
    },
    slide: {
      doi: '10.1007/978-3-030-17656-3_4',
      cite: 'Viet Tung Hoang, David Miller and Ni Trieu, “Attacks only Get Better: How to Break FF3 on Large Domains,” Advances in Cryptology – EUROCRYPT 2019, 2019, pp. 85–116',
      short: 'Hoang, Miller and Trieu (EUROCRYPT 2019)', library: 'EP2019-0244', checkedUtc: '2026-12-11T00:00:00Z',
    },
  },
  exhibits: {
    'mode-scope': [
      { paper: 'standard', why: 'Sections 4–6 define the FF1 and FF3 interfaces, parameters, and minimum-domain requirement used by the scope timeline.' },
      { paper: 'ff3Small', why: 'Sections 3–4 explain why small FF3 domains and many chosen tweaks expose structure and motivate the later parameter revision.' },
    ],
    'shape-leakage': [
      { paper: 'privacy', why: 'Sections 3.1–3.2 analyze how format and auxiliary information can narrow records without decrypting them; the lab uses an invented roster rather than importing the paper’s empirical rates.' },
    ],
    'swap-or-not-contrast': [
      { paper: 'curse', why: 'Sections 3–5 give multi-target attacks on small-domain Feistel FPE and the query/round limits summarized in this contrast.' },
      { paper: 'linear', why: 'Sections 3–5 derive linear distinguishers for FF3-1 and make clear that a result on a tiny classroom domain is parameter-specific.' },
      { paper: 'swap', why: 'Figure 1 defines swap-or-not, and Theorem 4 supplies the per-tweak security bound recomputed by the table.' },
      { paper: 'slide', why: 'Sections 3–5 develop FF3 slide attacks at larger domains; the page lists them as work this toy browser experiment cannot reproduce.' },
    ],
    challenge: [
      { paper: 'recovery', why: 'Sections 4–5 define the chosen-tweak message-recovery game and Left-Half Recovery vote implemented by the four exercises.' },
      { paper: 'swap', why: 'Figure 1 and Theorem 4 define the independent contrast construction and its bound.' },
    ],
  },
  labels: {
    'mode-scope': 'Scope and standard history',
    'shape-leakage': 'Format re-identification',
    'swap-or-not-contrast': 'Small-domain attacks and swap-or-not',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}

export function readingListMarkdown(): string {
  return readingMarkdown(READING_DATA);
}

const escapeHtml = (value: string): string => value.replace(/[&<>"']/g, character => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[character]!);

/** Existing non-Challenge exhibit panels consume the same shared card-note
 * renderer, then add only their host paragraph markup. */
export function readingNoteMarkup(id: keyof typeof READING_DATA.exhibits): string {
  const card = withReading(id, { construction: '', game: '', budget: '', predict: '' });
  const notes = card.notes ?? [];
  const links = card.links ?? [];
  return notes.map((note, index) => {
    const link = links[index];
    return `${escapeHtml(note)}${link ? ` <a href="${escapeHtml(link.href)}">${escapeHtml(link.label)}</a>` : ''}`;
  }).join(' ');
}
