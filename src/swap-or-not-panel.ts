import { swapOrNotBound, swapOrNotPair } from "./challenge/exact.ts";

/** FF3-1's numeral of a two-symbol half "ab" is 2b + a: swap the two bits. */
const num = (h: number): number => ((h & 1) << 1) | (h >> 1);

export interface SwapOrNotRow {
  readonly rounds: number;
  /** Mean over all 48 (L, L', R) of Pr[vote = target] for one tweak. */
  readonly target: number;
  /** Mean over the same 48 of the most likely wrong vote. */
  readonly bestOther: number;
  /** CL16264 Thm 4 at N = 16 and two queries per tweak. */
  readonly bound: number;
}

/**
 * Exact per-tweak vote of the FF3-1 worked program against random swap-or-not
 * rounds, averaged over every message pair the game can draw.
 */
export function swapOrNotRow(rounds: number): SwapOrNotRow {
  let target = 0;
  let bestOther = 0;
  for (let l = 0; l < 4; l += 1) {
    for (let lp = 0; lp < 4; lp += 1) {
      if (l === lp) continue;
      for (let r = 0; r < 4; r += 1) {
        const pair = swapOrNotPair(rounds, 4, (l << 2) | r, (lp << 2) | r);
        const vote = new Float64Array(4);
        for (let a = 0; a < 16; a += 1) {
          for (let b = 0; b < 16; b += 1) {
            const s = (num(a >> 2) - num(b >> 2) + num(lp) + 8) % 4;
            vote[num(s)] += pair[a * 16 + b];
          }
        }
        target += vote[l];
        bestOther += Math.max(...[0, 1, 2, 3].filter((v) => v !== l).map((v) => vote[v]));
      }
    }
  }
  return { rounds, target: target / 48, bestOther: bestOther / 48, bound: swapOrNotBound(rounds, 16, 2) };
}

export const PANEL_ROUNDS = [1, 2, 4, 8, 16, 32, 64, 108] as const;

const fmt = (x: number): string => (Math.abs(x) >= 0.001 ? x.toFixed(4) : x === 0 ? "0" : x.toExponential(1));

export function mountSwapOrNotPanel(): void {
  const section = document.createElement("section");
  section.className = "panel";
  section.id = "swap-or-not-contrast";
  section.setAttribute("aria-labelledby", "son-heading");
  section.innerHTML = `<h2 id="son-heading">Contrast: what more rounds, and a different shuffle, buy</h2>
    <p>The vote works because each Feistel round passes the difference of the left halves forward with only a small chance of scrambling it. Bellare, Hoang and Tessaro note that their attacks are put out of reach simply by raising the round count on small domains, as the earlier BRS proposal did. Swap-or-not is a different answer: a shuffle whose security proof covers every adversary up to nearly the whole domain, at the price of many rounds.</p>
    <p>Compute, exactly, what one tweak shows the FF3-1 worked program when the cipher is swap-or-not with R random rounds on the same 16 points. The vote concentrates on the target only while the target is more likely than every wrong value. For comparison, 8-round FF3-1's ideal-function model gives the target 0.2771 against a best wrong value of 0.2615.</p>
    <button id="son-run" type="button">Compute the swap-or-not table</button>
    <p id="son-status" role="status" aria-live="polite">Not computed yet.</p>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Swap-or-not per-tweak vote and proven bound" id="son-wrap" hidden>
      <table>
        <caption>Mean over all 48 message pairs. The Theorem 4 bound applies to any program, per tweak, at two queries; multiply by the number of tweaks for a whole game.</caption>
        <thead><tr><th scope="col">Rounds</th><th scope="col">Pr[vote = target]</th><th scope="col">Best wrong vote</th><th scope="col">Target lead</th><th scope="col">Thm 4 bound per tweak</th><th scope="col">× 8192 tweaks</th></tr></thead>
        <tbody id="son-body"></tbody>
      </table>
    </div>
    <p>Read the table carefully. This one attack loses its lead long before the proof says anything useful: summed over an 8192-tweak game, the proven bound stays above 1 until somewhere between 64 and 108 rounds. A measured failure of one attack at 16 rounds is not evidence that 16 rounds are enough. The proof is what covers attacks nobody has written yet.</p>
    <h3>What this page cannot reproduce at real parameters</h3>
    <ul>
      <li>CL394's attack at useful sizes: an 8-bit domain already needs 2<sup>32</sup> examples for FF3 and 2<sup>40</sup> for FF1 (their Fig. 2).</li>
      <li>Hoang, Tessaro and Trieu's multi-target known-plaintext attacks, and Hoang, Miller and Trieu's slide attacks on FF3 (about 2<sup>30</sup> operations for six-digit PINs).</li>
      <li>Any domain at the 10<sup>6</sup>-value floor. The challenge domain has 16 points and lies outside the standard on purpose.</li>
    </ul>
    <p class="hint">Sources (Master Catalog): Bellare, Hoang, Tessaro, CCS 2016, CL394, doi:10.1145/2976749.2978390 · Hoang, Tessaro, Trieu, CRYPTO 2018, CL393, doi:10.1007/978-3-319-96884-1_8 · Hoang, Miller, Trieu, EUROCRYPT 2019, EP2019-0244, doi:10.1007/978-3-030-17656-3_4 · Hoang, Morris, Rogaway, CRYPTO 2012, CL16264, doi:10.1007/978-3-642-32009-5_1.</p>`;
  document.querySelector("main")!.append(section);
  const run = section.querySelector<HTMLButtonElement>("#son-run")!;
  const status = section.querySelector<HTMLElement>("#son-status")!;
  const body = section.querySelector<HTMLElement>("#son-body")!;
  const wrap = section.querySelector<HTMLElement>("#son-wrap")!;
  run.addEventListener("click", async () => {
    run.disabled = true;
    status.textContent = "Computing exact distributions…";
    body.replaceChildren();
    for (const rounds of PANEL_ROUNDS) {
      await new Promise((resolve) => setTimeout(resolve, 0));
      const row = swapOrNotRow(rounds);
      const tr = document.createElement("tr");
      const cells = [String(rounds), fmt(row.target), fmt(row.bestOther), fmt(row.target - row.bestOther), fmt(row.bound), fmt(row.bound * 8192)];
      cells.forEach((text, i) => {
        const cell = document.createElement(i === 0 ? "th" : "td");
        if (i === 0) cell.setAttribute("scope", "row");
        cell.textContent = text;
        tr.append(cell);
      });
      body.append(tr);
    }
    wrap.hidden = false;
    status.textContent = `Computed ${PANEL_ROUNDS.length} rows from exact distributions.`;
    run.disabled = false;
  });
}
