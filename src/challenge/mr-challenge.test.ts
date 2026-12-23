/**
 * Deterministic checks on the message-recovery challenger. Every expected value
 * here is written from the specification (NIST ACVP FF3-1 samples, CL394's
 * game, CL16264 Fig. 1) or from the brief's independent Python computation —
 * never read back from the challenger itself.
 */
import { describe, expect, it, vi } from "vitest";
import { readFileSync } from 'node:fs';
import { ff3_1EncryptUnchecked } from "../ff3";
import { importFf3KeyFromHex, stringToSymbols } from "../ff1";
import { ff3_1EncryptBatchUnchecked } from "./ff3-batch";
import { createMrChallenge, MR_SPECS, type MrConstruction } from "./mr-challenge";
import { seededPlatform } from "./test-platform";
import { feistelLeftPair, idealVoteDistribution, swapOrNotBound, voteDistribution } from "./exact";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

const bits = (code: number, width: number) => Array.from({ length: width }, (_, i) => (code >> (width - 1 - i)) & 1);
const code = (s: number[]) => s.reduce((a, b) => (a << 1) | b, 0);

describe("batched FF3-1 matches the standard and the lab's WebCrypto FF3-1", () => {
  const R10 = "0123456789";
  const R26 = "abcdefghijklmnopqrstuvwxyz";
  const R64 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/";
  const cases: Array<[string, number, string, string, string, string]> = [
    ["2de79d232df5585d68ce47882ae256d6", 10, R10, "3992520240", "cbd09280979564", "8901801106"],
    ["01c63017111438f7fc8e24eb16c71ab5", 10, R10, "60761757463116869318437658042297305934914824457484538562", "c4e822dcd09f27", "35637144092473838892796702739628394376915177448290847293"],
    ["718385e6542534604419e83ce387a437", 26, R26, "wfmwlrorcd", "b6f35084fa90e1", "ywowehycyd"],
    ["aee87d0d485b3afd12bd1e0b9d03d50d", 64, R64, "ixvuuIHr0e", "5f9140601d224b", "GR90R1q838"],
    ["f62edb777a671075d47563f3a1e9ac797aa706a2d8e02fc8", 10, R10, "4406616808", "493b8451bf6716", "1807744762"],
    ["49ccb8f62d941e5684599eca0300937b5c766d053e109777", 26, R26, "jaxlrchjjx", "0bfcf75cdc2fc1", "kjdbfqyahd"],
    ["1faa03eff55a06f8fab3f1dc57127d493e2f8f5c365540467a3a055bdbe6481d", 10, R10, "3679409436", "4d67130c030445", "1735794859"],
    ["6187f8bde99f7daf9e3ee8a8654308e7e51d31fa88affaeb5592041c033b736b", 26, R26, "mkblaoiyfd", "5820812b3d5dd1", "ifpyiihvvq"],
  ];
  it("reproduces every NIST ACVP FF3-1 sample vector the lab pins", () => {
    for (const [key, radix, alphabet, pt, tweak, expected] of cases) {
      const [ct] = ff3_1EncryptBatchUnchecked(Buffer.from(key, "hex"), radix, [stringToSymbols(pt, alphabet)], [Buffer.from(tweak, "hex")]);
      expect(ct.map((d) => alphabet[d]).join("")).toBe(expected);
    }
  });
  it('independently reproduces the shared browser/Python kit fixtures', () => {
    const fixtures = JSON.parse(readFileSync('python/fixtures/vectors.json', 'utf8')) as Array<{
      name: string; key: string; radix: number; plaintext: string; tweak: string; ciphertext: string;
    }>;
    for (const fixture of fixtures) {
      const [ciphertext] = ff3_1EncryptBatchUnchecked(
        Buffer.from(fixture.key, 'hex'),
        fixture.radix,
        [Array.from(fixture.plaintext, Number)],
        [Buffer.from(fixture.tweak, 'hex')],
      );
      expect(ciphertext.join(''), fixture.name).toBe(fixture.ciphertext);
    }
  });
  it("equals ff3_1EncryptUnchecked on random 4-bit binary inputs and random tweaks", async () => {
    const p = seededPlatform("batch-vs-webcrypto");
    const rawKey = p.randomBytes(32);
    const key = await importFf3KeyFromHex(hex(rawKey));
    const pts: number[][] = [];
    const tws: Uint8Array[] = [];
    for (let i = 0; i < 64; i += 1) {
      pts.push(bits(i % 16, 4));
      tws.push(p.randomBytes(7));
    }
    const batch = ff3_1EncryptBatchUnchecked(rawKey, 2, pts, tws);
    for (let i = 0; i < pts.length; i += 1) expect(batch[i]).toEqual(await ff3_1EncryptUnchecked(key, 2, pts[i], tws[i]));
  });
});

describe("exact per-tweak distributions match the brief's independent computation", () => {
  it("FF3-1 shape (r = 8, M = N = 4, addition): L = 1, L' = 0 gives 0.199951 / 0.277100 / 0.261475 / 0.261475", () => {
    const v = voteDistribution(feistelLeftPair(8, 4, 4, "add", 1, 0, 0), 4, "add", 0);
    expect(Array.from(v, (x) => x.toFixed(6))).toEqual(["0.199951", "0.277100", "0.261475", "0.261475"]);
  });
  it("warm-up shape (r = 4, M = N = 16, xor): Pr[target] = 0.121094, every other non-L' value 0.058594", () => {
    const v = voteDistribution(feistelLeftPair(4, 16, 16, "xor", 5, 9, 3), 16, "xor", 9);
    expect(v[5].toFixed(6)).toBe("0.121094");
    expect(v[0].toFixed(6)).toBe("0.058594");
  }, 60_000); // exact dynamic programming over 16^4 states: seconds on a busy machine
  it("an ideal permutation gives 4/15 to each value other than L' and 3/15 to L'", () => {
    expect(Array.from(idealVoteDistribution(4, 4, 2), (x) => x * 15)).toEqual([4, 4, 3, 4].map((x) => expect.closeTo(x, 12)));
  });
  it("CL16264 Theorem 4 at N = 16, two queries: 4.6e-7 at 108 rounds, 0.080 at 32", () => {
    expect(swapOrNotBound(108, 16, 2)).toBeCloseTo(4.608e-7, 9);
    expect(swapOrNotBound(32, 16, 2)).toBeCloseTo(0.08018, 4);
  });
});

/** Swap-or-not, written from CL16264 Fig. 1 separately from the challenger. */
function swapOrNotReference(x: number, material: Uint8Array, rounds: number): number {
  for (let i = 0; i < rounds; i += 1) {
    const k = material[3 * i] % 16;
    const f = (v: number) => ((material[3 * i + 1] + 256 * material[3 * i + 2]) >> v) & 1;
    const other = k ^ x;
    if (f(x > other ? x : other) === 1) x = other;
  }
  return x;
}

async function playOnce(construction: MrConstruction, seed: string, q: number, answer: (r: { known: number; ciphertexts: Uint8Array }) => number) {
  const platform = seededPlatform(seed);
  const game = await createMrChallenge(construction, platform);
  const response = (await game.oracles.examples(q)) as { known: number; ciphertexts: Uint8Array };
  const outcome = await game.finish(Uint8Array.of(answer(response)));
  return { platform, response, outcome, record: outcome.record as { known: number; target: number; guess: number } };
}

describe("message-recovery game semantics", () => {
  it("replays FF3-1 pairs under one shared tweak with the lab's WebCrypto FF3-1", async () => {
    const { platform, response, record } = await playOnce("ff3-1", "replay", 16, () => 0);
    expect(platform.draws[0], "every FF3-1 game first draws its own 32-byte AES key").toHaveLength(32);
    const key = await importFf3KeyFromHex(hex(platform.draws[0]));
    const tweaks = platform.draws.filter((d) => d.length === 7);
    expect(tweaks).toHaveLength(16);
    for (let t = 0; t < 16; t += 1) {
      expect(response.ciphertexts[2 * t]).toBe(code(await ff3_1EncryptUnchecked(key, 2, bits(record.known, 4), tweaks[t])));
      expect(response.ciphertexts[2 * t + 1]).toBe(code(await ff3_1EncryptUnchecked(key, 2, bits(record.target, 4), tweaks[t])));
    }
  });

  it("swap-or-not matches an independent reimplementation of CL16264 Fig. 1 at 108 rounds", async () => {
    const { platform, response, record } = await playOnce("swap-or-not", "son-ref", 8, () => 0);
    const found = platform.draws.find((d) => d.length === 8 * 3 * 108);
    expect(found, "one draw of 3 bytes per round per tweak, for 108 rounds").toBeInstanceOf(Uint8Array);
    const all = found as Uint8Array;
    for (let t = 0; t < 8; t += 1) {
      const material = all.subarray(t * 3 * 108, (t + 1) * 3 * 108);
      expect(response.ciphertexts[2 * t]).toBe(swapOrNotReference(record.known, material, 108));
      expect(response.ciphertexts[2 * t + 1]).toBe(swapOrNotReference(record.target, material, 108));
    }
  });

  it("returns exactly 2q ciphertext bytes for the q the program asked for", async () => {
    for (const q of [1, 3, 100]) {
      const { response } = await playOnce("random-perm", `len-${q}`, q, () => 0);
      expect(response.ciphertexts).toHaveLength(2 * q);
    }
  });

  it("the returns-X′ program never wins, and an answer equal to the target always does", async () => {
    for (let g = 0; g < 40; g += 1) {
      const known = await playOnce("random-perm", `known-${g}`, 1, (r) => r.known);
      expect(known.outcome.won).toBe(false);
      expect(known.record.target).not.toBe(known.record.known);
    }
    // Replay the same seed, so the second game has the same target, and answer it.
    const first = await playOnce("random-perm", "hit", 1, () => 0);
    const again = await playOnce("random-perm", "hit", 1, () => first.record.target);
    expect(again.outcome.won).toBe(true);
  });

  it("samples every (L′, L, R) with L ≠ L′ across games, sharing R", async () => {
    const seen = new Set<string>();
    for (let g = 0; g < 600; g += 1) {
      const { record } = await playOnce("random-perm", `fresh-${g}`, 1, () => 0);
      expect(record.known & 3).toBe(record.target & 3);
      expect(record.known >> 2).not.toBe(record.target >> 2);
      seen.add(`${record.known}/${record.target}`);
    }
    expect(seen.size).toBe(48);
  });

  it("a second examples() call aborts the game, and the failure stays fatal", async () => {
    const game = await createMrChallenge("random-perm", seededPlatform("twice"));
    await game.oracles.examples(4);
    await expect(game.oracles.examples(4)).rejects.toThrow("examples(q) may be called once per game.");
    expect(() => game.parseResult(0)).toThrow("examples(q) may be called once per game.");
    await expect(game.oracles.examples(4)).rejects.toThrow("examples(q) may be called once per game.");
  });

  it("an oracle error stays fatal for the rest of the game", async () => {
    const game = await createMrChallenge("ff3-1", seededPlatform("fatal"));
    await expect(game.oracles.examples(0)).rejects.toThrow(RangeError);
    expect(() => game.finish(0 as never)).toThrow("examples(q) needs an integer q from 1 through 8192.");
  });

  it("rejects a result while a query is outstanding", async () => {
    const game = await createMrChallenge("swap-or-not", seededPlatform("pending"));
    const call = game.oracles.examples(2);
    expect(() => game.finish(Uint8Array.of(0))).toThrow("Await every oracle query before returning an answer.");
    await call.catch(() => undefined);
  });

  it("every construction on the 4-bit domain returns the same response representation and the same exact errors", async () => {
    const shapes: string[] = [];
    const errors: string[] = [];
    for (const construction of ["ff3-1", "random-perm", "swap-or-not"] as const) {
      const game = await createMrChallenge(construction, seededPlatform(`shape-${construction}`));
      const r = (await game.oracles.examples(5)) as Record<string, unknown>;
      shapes.push(JSON.stringify(Object.keys(r).sort().map((k) => [k, Object.prototype.toString.call(r[k]), k === "ciphertexts" ? (r[k] as Uint8Array).length : r[k] === undefined])));
      expect(r.ciphertexts).toBeInstanceOf(Uint8Array);
      for (const bad of [0, 8193, 1.5, "8", null, [1]]) {
        const g2 = await createMrChallenge(construction, seededPlatform(`err-${construction}`));
        errors.push(await g2.oracles.examples(bad).then(() => "no error", (e: Error) => `${e.name}: ${e.message}`));
      }
      const g3 = await createMrChallenge(construction, seededPlatform(`parse-${construction}`));
      for (const bad of [-1, 16, 2.5, "3", null]) {
        try { g3.parseResult(bad); errors.push("accepted"); } catch (e) { errors.push((e as Error).message); }
        break; // the first invalid result is fatal; record that one message
      }
    }
    expect(new Set(shapes).size).toBe(1);
    const per = errors.length / 3;
    for (let i = 0; i < per; i += 1) {
      expect(errors[i]).toBe(errors[i + per]);
      expect(errors[i]).toBe(errors[i + 2 * per]);
    }
  });

  it("accepts q up to each construction's budget and refuses everything else with one message", async () => {
    for (const construction of ["feistel-ideal", "ff3-1", "random-perm", "swap-or-not"] as const) {
      const max = MR_SPECS[construction].maxTweaks;
      if (construction !== "ff3-1") {
        const game = await createMrChallenge(construction, seededPlatform(`max-${construction}`));
        const response = (await game.oracles.examples(max)) as { ciphertexts: Uint8Array; tweaks: number };
        expect(response.tweaks).toBe(max);
        expect(response.ciphertexts).toHaveLength(2 * max);
      }
      for (const bad of [0, -1, max + 1, 1.5, Number.NaN, true, "8", null, [1], undefined]) {
        const game = await createMrChallenge(construction, seededPlatform(`bad-${construction}`));
        await expect(game.oracles.examples(bad), `${construction} q = ${String(bad)}`).rejects.toThrow(`examples(q) needs an integer q from 1 through ${max}.`);
      }
    }
  });

  it("accepts exactly one byte inside the domain as the answer", async () => {
    const accepted = async (construction: MrConstruction, value: number) => {
      const game = await createMrChallenge(construction, seededPlatform(`answer-${construction}-${value}`));
      await game.oracles.examples(1);
      expect(game.parseResult(Uint8Array.of(value))[0]).toBe(value);
    };
    await accepted("ff3-1", 15);
    await accepted("feistel-ideal", 255);
    for (const [construction, bad, max] of [
      ["ff3-1", Uint8Array.of(16), 15], ["random-perm", Uint8Array.of(255), 15], ["swap-or-not", new Uint8Array(0), 15],
      ["ff3-1", Uint8Array.of(1, 1), 15], ["ff3-1", [5], 15], ["ff3-1", 5, 15], ["ff3-1", "\u0005", 15],
    ] as const) {
      const game = await createMrChallenge(construction, seededPlatform(`bad-answer-${construction}`));
      await game.oracles.examples(1);
      expect(() => game.parseResult(bad), `${construction} ${String(bad)}`).toThrow(`Return exactly one byte whose value is from 0 through ${max}.`);
      // The refusal ends the game: even the right answer is refused afterwards.
      expect(() => game.finish(Uint8Array.of(0))).toThrow(`Return exactly one byte whose value is from 0 through ${max}.`);
    }
  });

  it("answers examples(q) with the public fields only", async () => {
    for (const construction of ["feistel-ideal", "ff3-1", "random-perm", "swap-or-not"] as const) {
      const game = await createMrChallenge(construction, seededPlatform(`fields-${construction}`));
      const response = (await game.oracles.examples(3)) as Record<string, unknown>;
      expect(Object.keys(response).sort()).toEqual(["ciphertexts", "domainBits", "halfBits", "known", "tweaks"]);
      expect([response.domainBits, response.halfBits, response.tweaks]).toEqual([MR_SPECS[construction].domainBits, MR_SPECS[construction].halfBits, 3]);
    }
  });

  it("draws every secret from crypto.getRandomValues when no test source is given", async () => {
    const spy = vi.spyOn(crypto, "getRandomValues");
    try {
      const keys: string[] = [];
      for (let g = 0; g < 2; g += 1) {
        spy.mockClear();
        const game = await createMrChallenge("ff3-1");
        expect(spy).toHaveBeenCalled();
        keys.push(hex(spy.mock.calls[0][0] as Uint8Array));
        await game.oracles.examples(2);
        await game.finish(Uint8Array.of(0));
      }
      expect(keys[0]).toHaveLength(64);
      expect(keys[0]).not.toBe(keys[1]);
    } finally {
      spy.mockRestore();
    }
  });

  it("publishes the budgets the brief specifies", () => {
    expect(MR_SPECS["feistel-ideal"]).toEqual({ domainBits: 8, halfBits: 4, maxTweaks: 128 });
    for (const c of ["ff3-1", "random-perm", "swap-or-not"] as const) expect(MR_SPECS[c]).toEqual({ domainBits: 4, halfBits: 2, maxTweaks: 8192 });
  });
});
