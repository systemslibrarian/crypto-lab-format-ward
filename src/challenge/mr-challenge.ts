/**
 * Message-recovery (mr) challenge — Bellare, Hoang and Tessaro, CCS 2016
 * (Master Catalog CL394, DOI 10.1145/2976749.2978390), §4 game and §5
 * Left-Half Recovery sampler.
 *
 * One game:
 *   - a known message X' = (L', R) and a target X = (L, R) share their right
 *     half; L is uniform over the M - 1 left halves other than L';
 *   - each of q distinct tweaks encrypts BOTH messages;
 *   - the program receives X' and the 2q ciphertexts, never X, the key or
 *     the tweak values, and must name X.
 * The guessing baseline is 1/(M - 1) (CL394, proof of Thm 5.1).
 *
 * The same sampler and the same wire format feed four constructions, so one
 * student program meets all four:
 *   feistel-ideal  ideal 4-round Feistel, xor halves, 8-bit domain (warm-up)
 *   ff3-1          real FF3-1, radix 2, length 4 (16 points, below the 10^6 floor)
 *   random-perm    an independent uniform permutation per tweak (null control)
 *   swap-or-not    Hoang-Morris-Rogaway swap-or-not, 108 rounds, random round
 *                  keys and functions (CL16264, DOI 10.1007/978-3-642-32009-5_1)
 */
import type { StudentGame, StudentQuery } from "crypto-lab-hidden-bit/experiments";
import { ff3_1EncryptBatchUnchecked } from "./ff3-batch.ts";

export type MrConstruction = "feistel-ideal" | "ff3-1" | "random-perm" | "swap-or-not";

export interface MrSpec {
  /** Total bits per message; the left and right halves are half of that each. */
  readonly domainBits: 8 | 4;
  readonly halfBits: 4 | 2;
  /** Largest q a program may request in its one examples() call. */
  readonly maxTweaks: number;
}

export const MR_SPECS: Readonly<Record<MrConstruction, MrSpec>> = Object.freeze({
  "feistel-ideal": { domainBits: 8, halfBits: 4, maxTweaks: 128 },
  "ff3-1": { domainBits: 4, halfBits: 2, maxTweaks: 8192 },
  "random-perm": { domainBits: 4, halfBits: 2, maxTweaks: 8192 },
  "swap-or-not": { domainBits: 4, halfBits: 2, maxTweaks: 8192 },
});

export const FEISTEL_IDEAL_ROUNDS = 4;
export const SWAP_OR_NOT_ROUNDS = 108;

/** Parent-side randomness. Tests inject a seeded source; students never see it. */
export interface MrPlatform {
  randomBytes(length: number): Uint8Array;
}

const webPlatform: MrPlatform = {
  randomBytes(length: number): Uint8Array {
    const out = new Uint8Array(length);
    for (let offset = 0; offset < length; offset += 65536) {
      crypto.getRandomValues(out.subarray(offset, Math.min(length, offset + 65536)));
    }
    return out;
  },
};

/** A buffered source of uniform integers below a bound, by rejection sampling. */
class Draw {
  private buffer: Uint8Array = new Uint8Array(0);
  private index = 0;
  constructor(private readonly platform: MrPlatform) {}
  bytes(length: number): Uint8Array {
    const value = this.platform.randomBytes(length);
    if (!(value instanceof Uint8Array) || value.length !== length) throw new Error("Random source returned an invalid byte string.");
    return value.slice();
  }
  private byte(): number {
    if (this.index >= this.buffer.length) {
      this.buffer = this.bytes(4096);
      this.index = 0;
    }
    return this.buffer[this.index++];
  }
  /** Uniform on [0, bound) for bound <= 256, no modulo bias. */
  below(bound: number): number {
    const limit = 256 - (256 % bound);
    for (;;) {
      const b = this.byte();
      if (b < limit) return b % bound;
    }
  }
}

export interface MrSecrets {
  readonly known: number;
  readonly target: number;
}

/** Sample X' = (L', R) and X = (L, R) with L != L', as in CL394 Fig. 6. */
export function sampleMessages(spec: MrSpec, draw: Draw): MrSecrets {
  const half = 1 << spec.halfBits;
  const lp = draw.below(half);
  const r = draw.below(half);
  // L uniform over the M - 1 values other than L'.
  const offset = 1 + draw.below(half - 1);
  const l = (lp + offset) % half;
  return { known: (lp << spec.halfBits) | r, target: (l << spec.halfBits) | r };
}

const bitsOf = (code: number, width: number): number[] =>
  Array.from({ length: width }, (_, i) => (code >> (width - 1 - i)) & 1);
const codeOf = (symbols: readonly number[]): number => symbols.reduce((acc, bit) => (acc << 1) | bit, 0);

/**
 * Encrypt the known and target messages under q fresh tweaks. Output layout,
 * shared by every construction: ciphertexts[2t] is the known message's
 * ciphertext under tweak t, ciphertexts[2t + 1] the target's, each one byte
 * holding the domainBits-bit ciphertext code (left half in the high bits).
 */
export function encryptExamples(
  construction: MrConstruction,
  secrets: MrSecrets,
  q: number,
  draw: Draw,
  key: Uint8Array,
): Uint8Array {
  const spec = MR_SPECS[construction];
  const out = new Uint8Array(2 * q);
  const halfMask = (1 << spec.halfBits) - 1;
  if (construction === "feistel-ideal") {
    // Independent lazily sampled random round functions per (tweak, round).
    for (let t = 0; t < q; t += 1) {
      const tables = Array.from({ length: FEISTEL_IDEAL_ROUNDS }, () => new Map<number, number>());
      const f = (round: number, x: number): number => {
        let y = tables[round].get(x);
        if (y === undefined) {
          y = draw.below(halfMask + 1);
          tables[round].set(x, y);
        }
        return y;
      };
      const enc = (x: number): number => {
        let l = x >> spec.halfBits;
        let r = x & halfMask;
        for (let i = 0; i < FEISTEL_IDEAL_ROUNDS; i += 1) {
          if (i % 2 === 0) l ^= f(i, r);
          else r ^= f(i, l);
        }
        return (l << spec.halfBits) | r;
      };
      out[2 * t] = enc(secrets.known);
      out[2 * t + 1] = enc(secrets.target);
    }
    return out;
  }
  if (construction === "ff3-1") {
    const tweaks: Uint8Array[] = [];
    const seen = new Set<string>();
    while (tweaks.length < q) {
      const tweak = draw.bytes(7);
      const id = Array.from(tweak).join(",");
      if (seen.has(id)) continue;
      seen.add(id);
      tweaks.push(tweak);
    }
    const plaintexts: number[][] = [];
    const tweakList: Uint8Array[] = [];
    for (const tweak of tweaks) {
      plaintexts.push(bitsOf(secrets.known, spec.domainBits), bitsOf(secrets.target, spec.domainBits));
      tweakList.push(tweak, tweak);
    }
    const cipher = ff3_1EncryptBatchUnchecked(key, 2, plaintexts, tweakList);
    for (let k = 0; k < cipher.length; k += 1) out[k] = codeOf(cipher[k]);
    return out;
  }
  if (construction === "random-perm") {
    const size = 1 << spec.domainBits;
    for (let t = 0; t < q; t += 1) {
      // Only two images of an independent uniform permutation are needed.
      const yKnown = draw.below(size);
      const yTarget = (yKnown + 1 + draw.below(size - 1)) % size;
      out[2 * t] = yKnown;
      out[2 * t + 1] = yTarget;
    }
    return out;
  }
  // Swap-or-not (CL16264 Fig. 1) on ({0,1}^4, xor): per round a key K_i and a
  // round function F_i : {0,1}^4 -> {0,1}, both uniformly random and fresh per
  // tweak — the information-theoretic setting of CL16264 Thm 4.
  const size = 1 << spec.domainBits;
  // Three bytes per round per tweak: K_i in the low bits of the first, the
  // 16-entry truth table of F_i in the next two. Drawn in one call for all tweaks.
  const perTweak = 3 * SWAP_OR_NOT_ROUNDS;
  const all = draw.bytes(perTweak * q);
  for (let t = 0; t < q; t += 1) {
    const base = perTweak * t;
    const enc = (x0: number): number => {
      let x = x0;
      for (let i = 0; i < SWAP_OR_NOT_ROUNDS; i += 1) {
        const k = all[base + 3 * i] & (size - 1);
        const table = all[base + 3 * i + 1] | (all[base + 3 * i + 2] << 8);
        const partner = k ^ x;
        const hat = Math.max(x, partner);
        if ((table >> hat) & 1) x = partner;
      }
      return x;
    };
    out[2 * t] = enc(secrets.known);
    out[2 * t + 1] = enc(secrets.target);
  }
  return out;
}

function parseTweakCount(raw: unknown, spec: MrSpec): number {
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 1 || raw > spec.maxTweaks) {
    throw new RangeError(`examples(q) needs an integer q from 1 through ${spec.maxTweaks}.`);
  }
  return raw;
}

const bin = (code: number, width: number): string => code.toString(2).padStart(width, "0");

/** One independent mr game; every secret stays inside this closure. */
export async function createMrChallenge(
  construction: MrConstruction,
  platform: MrPlatform = webPlatform,
): Promise<StudentGame<Uint8Array>> {
  if (!Object.hasOwn(MR_SPECS, construction)) throw new TypeError("Unknown construction.");
  const spec = MR_SPECS[construction];
  const draw = new Draw(platform);
  const key = construction === "ff3-1" ? draw.bytes(32) : new Uint8Array(0);
  const secrets = sampleMessages(spec, draw);
  const transcript: StudentQuery[] = [];
  let tweaksUsed = 0;
  let calls = 0;
  let pending = 0;
  let closed = false;
  let failure: Error | undefined;

  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error("The oracle failed.");
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error("This game is already closed.");
  };
  const parseResult = (raw: unknown): Uint8Array => {
    checkOpen();
    if (!(raw instanceof Uint8Array) || raw.length !== 1 || raw[0] >= 1 << spec.domainBits) {
      return fail(new TypeError(`Return exactly one byte whose value is from 0 through ${(1 << spec.domainBits) - 1}.`));
    }
    return raw;
  };

  return {
    oracles: Object.freeze({
      examples: async (raw: unknown) => {
        checkOpen();
        let q: number;
        try {
          q = parseTweakCount(raw, spec);
          if (calls >= 1) throw new RangeError("examples(q) may be called once per game.");
          calls += 1;
        } catch (error) {
          return fail(error);
        }
        pending += 1;
        try {
          // Yield once, so a program that returns without awaiting this call is
          // caught by the pending check in finish() rather than racing it.
          await Promise.resolve();
          const ciphertexts = encryptExamples(construction, secrets, q, draw, key);
          checkOpen();
          tweaksUsed = q;
          transcript.push({
            method: "examples",
            input: `q = ${q}`,
            output: `known X′ = ${bin(secrets.known, spec.domainBits)}; ${ciphertexts.length} ciphertext bytes; first pairs ${Array.from(ciphertexts.slice(0, 8), (c) => bin(c, spec.domainBits)).join(" ")}`,
          });
          return {
            known: secrets.known,
            domainBits: spec.domainBits,
            halfBits: spec.halfBits,
            tweaks: q,
            ciphertexts,
          };
        } catch (error) {
          return fail(error);
        } finally {
          pending -= 1;
        }
      },
    }),
    parseResult,
    finish: (answer: Uint8Array) => {
      const guess = parseResult(answer)[0];
      if (pending !== 0) return fail(new Error("Await every oracle query before returning an answer."));
      closed = true;
      key.fill(0);
      const won = guess === secrets.target;
      const half = 1 << spec.halfBits;
      return {
        won,
        title: won ? "Target message recovered" : "Wrong message",
        detail: `Your answer was ${bin(guess, spec.domainBits)}; the target was ${bin(secrets.target, spec.domainBits)}; the known message was ${bin(secrets.known, spec.domainBits)}. Guessing a left half other than L′ wins with probability 1/(M − 1) = 1/${half - 1}.`,
        queries: transcript.map((entry) => ({ ...entry })),
        record: { construction, tweaks: tweaksUsed, known: secrets.known, target: secrets.target, guess },
      };
    },
    dispose: () => {
      closed = true;
      key.fill(0);
    },
  };
}

export { Draw };
