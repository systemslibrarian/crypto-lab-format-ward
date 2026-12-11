/**
 * Statistical checks: the worked programs and the known-bad programs meet the
 * success rates the brief computed in advance (exact per-tweak distribution +
 * sampled majority vote, in Python, independently of this code). Games use a
 * seeded byte source, so every run sees the same games and the bands below
 * guard against a wrong model, not against bad luck. Each band is roughly
 * four standard deviations of a binomial at the stated game count.
 */
import { describe, expect, it } from "vitest";
import { createMrChallenge, type MrConstruction } from "./mr-challenge";
import { seededPlatform } from "./test-platform";
import { LHR_FF3_ATTACK, LHR_XOR_ATTACK } from "../student-challenge";

type Response = { known: number; ciphertexts: Uint8Array; halfBits: number; tweaks: number; domainBits: number };
type Program = (oracle: { examples: (q: unknown) => Promise<Response> }) => Promise<Uint8Array>;
const compile = (source: string): Program => new Function(`return (${source});`)() as Program;

export const XOR_GROUP_ATTACK = LHR_FF3_ATTACK.replace("(a - a1 + knownLeft + M) % M", "a ^ a1 ^ knownLeft");
export const NO_REVERSAL_ATTACK = LHR_FF3_ATTACK.replace("const num = h => ((h & 1) << 1) | (h >> 1);", "const num = h => h;");
const RETURN_KNOWN = `async function attack(oracle) { const r = await oracle.examples(1); return new Uint8Array([r.known]); }`;
const CONSTANT = `async function attack(oracle) { await oracle.examples(1); return new Uint8Array([4]); }`;
const UNIFORM_OTHER_LEFT = `async function attack(oracle) {
  const { known, halfBits } = await oracle.examples(1);
  const M = 1 << halfBits, lp = known >> halfBits;
  const left = (lp + 1 + crypto.getRandomValues(new Uint32Array(1))[0] % (M - 1)) % M;
  return new Uint8Array([(left << halfBits) | (known & (M - 1))]);
}`;

/** Play `games` games; every program sees the same examples in each game. */
async function rates(construction: MrConstruction, seed: string, games: number, sources: readonly string[]): Promise<number[]> {
  const programs = sources.map(compile);
  const wins = sources.map(() => 0);
  for (let g = 0; g < games; g += 1) {
    const game = await createMrChallenge(construction, seededPlatform(`${seed}-${g}`));
    let cached: Promise<Response> | undefined;
    const oracle = { examples: (q: unknown) => (cached ??= game.oracles.examples(q) as Promise<Response>) };
    const answers: Uint8Array[] = [];
    for (const program of programs) answers.push(await program(oracle));
    const record = (await game.finish(answers[0])).record as { target: number };
    answers.forEach((answer, i) => { wins[i] += Number(answer[0] === record.target); });
  }
  const out = wins.map((w) => w / games);
  console.log(`RATES ${construction} ${games} games: ${out.map((x) => x.toFixed(3)).join(" ")}`);
  return out;
}

describe("message-recovery success rates match the brief's predictions", () => {
  it("FF3-1, q = 8192: LHR ≈ 0.951; xor group ≈ 0.628; no reversal ≈ 0.412", async () => {
    const [good, xor, noRev] = await rates("ff3-1", "ff3", 60, [LHR_FF3_ATTACK, XOR_GROUP_ATTACK, NO_REVERSAL_ATTACK]);
    expect(good).toBeGreaterThanOrEqual(0.85);
    expect(xor).toBeGreaterThan(0.4);
    expect(xor).toBeLessThan(0.86);
    expect(noRev).toBeGreaterThan(0.2);
    expect(noRev).toBeLessThan(0.63);
  }, 120_000);

  it("warm-up, q = 128: LHR ≈ 0.746", async () => {
    const [good] = await rates("feistel-ideal", "warm", 300, [LHR_XOR_ATTACK]);
    expect(good).toBeGreaterThan(0.66);
    expect(good).toBeLessThan(0.83);
  }, 120_000);

  it("null construction: the FF3-1 program falls to the 1/3 baseline", async () => {
    const [good, uniform, constant, known] = await rates("random-perm", "null", 240, [LHR_FF3_ATTACK, UNIFORM_OTHER_LEFT, CONSTANT, RETURN_KNOWN]);
    for (const value of [good, uniform]) {
      expect(value).toBeGreaterThan(0.21);
      expect(value).toBeLessThan(0.46);
    }
    expect(constant).toBeLessThan(0.15); // 1/16: the target is uniform over all 16 codes
    expect(known).toBe(0);
  }, 120_000);

  it("swap-or-not, 108 rounds: the FF3-1 program falls to the 1/3 baseline", async () => {
    const [good] = await rates("swap-or-not", "son", 160, [LHR_FF3_ATTACK]);
    expect(good).toBeGreaterThan(0.19);
    expect(good).toBeLessThan(0.48);
  }, 120_000);
});
