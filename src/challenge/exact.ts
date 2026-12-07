/**
 * Exact per-tweak distributions for the message-recovery challenge, computed
 * WITHOUT touching src/ff3.ts or src/challenge/ff3-batch.ts. This is the lab's
 * independent account of what the Left-Half Recovery vote should see:
 *
 *   - Feistel: dynamic programming over (L, R, L', R') with ideal round
 *     functions — CL394 §5's model, in either the xor group or FF3's
 *     addition group (addition mod M on numerals).
 *   - swap-or-not: dynamic programming over the ordered pair (X, X') through
 *     random rounds of CL16264 Fig. 1.
 *   - an ideal permutation: closed form.
 *
 * Majority voting over q tweaks is then a multinomial; pluralitySuccess()
 * estimates it by sampling, from these exact per-tweak probabilities.
 */

export type Group = "xor" | "add";

const op = (group: Group, m: number) => ({
  plus: (a: number, b: number) => (group === "xor" ? a ^ b : (a + b) % m),
  minus: (a: number, b: number) => (group === "xor" ? a ^ b : (a - b + m) % m),
});

/**
 * Joint distribution of the left halves (A, A') of Feistel[r, M, N] outputs for
 * inputs (L, R) and (L', R), with independent uniformly random round
 * functions. Odd rounds (1, 3, ...) add F(right) into the left half. Returns a
 * flat array indexed A * M + A'.
 */
export function feistelLeftPair(r: number, m: number, n: number, group: Group, l: number, lp: number, rIn: number): Float64Array {
  const gl = op(group, m);
  const gr = op(group, n);
  let state = new Map<number, number>();
  const key = (a: number, b: number, ap: number, bp: number) => ((a * n + b) * m + ap) * n + bp;
  state.set(key(l, rIn, lp, rIn), 1);
  for (let i = 1; i <= r; i += 1) {
    const next = new Map<number, number>();
    const add = (k: number, p: number) => next.set(k, (next.get(k) ?? 0) + p);
    for (const [k, p] of state) {
      const bp = k % n;
      const ap = Math.floor(k / n) % m;
      const b = Math.floor(k / (n * m)) % n;
      const a = Math.floor(k / (n * m * n));
      if (i % 2 === 1) {
        if (b === bp) for (let f = 0; f < m; f += 1) add(key(gl.plus(a, f), b, gl.plus(ap, f), bp), p / m);
        else for (let f = 0; f < m; f += 1) for (let g = 0; g < m; g += 1) add(key(gl.plus(a, f), b, gl.plus(ap, g), bp), p / (m * m));
      } else if (a === ap) {
        for (let f = 0; f < n; f += 1) add(key(a, gr.plus(b, f), ap, gr.plus(bp, f)), p / n);
      } else {
        for (let f = 0; f < n; f += 1) for (let g = 0; g < n; g += 1) add(key(a, gr.plus(b, f), ap, gr.plus(bp, g)), p / (n * n));
      }
    }
    state = next;
  }
  const out = new Float64Array(m * m);
  for (const [k, p] of state) {
    const ap = Math.floor(k / n) % m;
    const a = Math.floor(k / (n * m * n));
    out[a * m + ap] += p;
  }
  return out;
}

/** Distribution of the vote s = A (-) A' (+) L' for one tweak. */
export function voteDistribution(pair: Float64Array, m: number, group: Group, lp: number): Float64Array {
  const g = op(group, m);
  const out = new Float64Array(m);
  for (let a = 0; a < m; a += 1) for (let ap = 0; ap < m; ap += 1) out[g.plus(g.minus(a, ap), lp)] += pair[a * m + ap];
  return out;
}

/** The same vote against an ideal permutation of Z_M x Z_N (any group). */
export function idealVoteDistribution(m: number, n: number, lp: number): Float64Array {
  const out = new Float64Array(m).fill(n / (m * n - 1));
  out[lp] = (n - 1) / (m * n - 1);
  return out;
}

/** Ordered pair (X, X') after `rounds` random swap-or-not rounds on {0,1}^bits. */
export function swapOrNotPair(rounds: number, bits: number, x: number, y: number): Float64Array {
  const size = 1 << bits;
  let p = new Float64Array(size * size);
  p[x * size + y] = 1;
  for (let i = 0; i < rounds; i += 1) {
    const q = new Float64Array(size * size);
    for (let a = 0; a < size; a += 1) {
      for (let b = 0; b < size; b += 1) {
        const w = p[a * size + b];
        if (w === 0) continue;
        for (let k = 0; k < size; k += 1) {
          const a2 = a ^ k;
          const b2 = b ^ k;
          const share = w / size;
          if (b === a2) {
            // Same orbit {a, a xor k}: one shared coin swaps both or neither.
            q[a * size + b] += share / 2;
            q[a2 * size + b2] += share / 2;
          } else {
            q[a * size + b] += share / 4;
            q[a2 * size + b] += share / 4;
            q[a * size + b2] += share / 4;
            q[a2 * size + b2] += share / 4;
          }
        }
      }
    }
    p = q;
  }
  return p;
}

/** CL16264 Thm 4: Adv^cca of SN[2r, N, +] after q queries; totalRounds = 2r. */
export function swapOrNotBound(totalRounds: number, n: number, q: number): number {
  const r = totalRounds / 2;
  return ((4 * n ** 1.5) / (r + 2)) * ((q + n) / (2 * n)) ** (r / 2 + 1);
}

/** A small deterministic PRNG for reproducible sampling in tests and the page. */
export function mulberry32(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Probability that the plurality of q i.i.d. votes with distribution p is the
 * target, ties going to the lowest value — CL394 Fig. 6 scans from 0 and keeps
 * the first maximum. Estimated with `reps` samples.
 */
export function pluralitySuccess(p: Float64Array, target: number, q: number, reps: number, rand: () => number): number {
  const cum = new Float64Array(p.length);
  let total = 0;
  for (let i = 0; i < p.length; i += 1) cum[i] = total += p[i];
  let wins = 0;
  const votes = new Int32Array(p.length);
  for (let rep = 0; rep < reps; rep += 1) {
    votes.fill(0);
    for (let k = 0; k < q; k += 1) {
      const u = rand() * total;
      let i = 0;
      while (i < cum.length - 1 && u >= cum[i]) i += 1;
      votes[i] += 1;
    }
    let best = 0;
    for (let s = 1; s < votes.length; s += 1) if (votes[s] > votes[best]) best = s;
    if (best === target) wins += 1;
  }
  return wins / reps;
}
