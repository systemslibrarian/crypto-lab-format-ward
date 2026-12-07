/**
 * Batched, synchronous FF3-1 encryption WITHOUT the SP 800-38G Rev. 1 domain
 * floor. It exists only for the message-recovery challenge, whose challenger
 * must produce 16,384 encryptions per game on a deliberately tiny domain.
 *
 * Why a second implementation: src/ff3.ts awaits one WebCrypto call per AES
 * block, and a game needs 8 rounds x 16,384 blocks. Here every round's blocks
 * for the whole batch go through ONE AES-ECB call of @noble/ciphers, so the key
 * schedule is expanded once per round rather than once per block.
 *
 * It follows the same algorithm as ff3_1EncryptUnchecked step for step, and
 * src/challenge/ff3-batch.test.ts holds it to that function on random inputs
 * and to the NIST ACVP FF3-1 sample vectors the lab already pins.
 */
import { ecb } from "@noble/ciphers/aes.js";

export type Symbols = readonly number[];

function powBig(base: bigint, exp: number): bigint {
  let out = 1n;
  for (let i = 0; i < exp; i += 1) out *= base;
  return out;
}

/** NUM_radix(REV(values)): the numeral of the reversed string. */
function numRev(values: Symbols, radix: number): bigint {
  const r = BigInt(radix);
  let out = 0n;
  for (let i = values.length - 1; i >= 0; i -= 1) out = out * r + BigInt(values[i]);
  return out;
}

/** REV(STR_radix^m(value)). */
function strRev(value: bigint, m: number, radix: number): number[] {
  const r = BigInt(radix);
  const out = new Array<number>(m);
  let x = value;
  for (let i = 0; i < m; i += 1) {
    out[i] = Number(x % r);
    x /= r;
  }
  return out;
}

/** FF3-1's 56-bit tweak split (SP 800-38G Rev. 1 draft). */
export function splitTweak56(tweak: Uint8Array): { tl: Uint8Array; tr: Uint8Array } {
  if (tweak.length !== 7) throw new Error("FF3-1 tweak must be exactly 7 bytes (56 bits).");
  return {
    tl: Uint8Array.of(tweak[0], tweak[1], tweak[2], tweak[3] & 0xf0),
    tr: Uint8Array.of(tweak[4], tweak[5], tweak[6], (tweak[3] & 0x0f) << 4),
  };
}

/**
 * Encrypt every plaintext[k] under tweak[k] with FF3-1 and the AES key `rawKey`
 * (the key as written in the standard; the byte reversal FF3-1 requires is
 * applied here). No minimum-domain check.
 */
export function ff3_1EncryptBatchUnchecked(
  rawKey: Uint8Array,
  radix: number,
  plaintexts: readonly Symbols[],
  tweaks: readonly Uint8Array[],
): number[][] {
  if (![16, 24, 32].includes(rawKey.length)) throw new Error("AES key must be 128, 192, or 256 bits.");
  if (!Number.isInteger(radix) || radix < 2 || radix > 65536) throw new Error("Radix must be an integer in [2, 65536].");
  if (plaintexts.length !== tweaks.length) throw new Error("Each plaintext needs exactly one tweak.");
  const count = plaintexts.length;
  if (count === 0) return [];
  const n = plaintexts[0].length;
  if (n < 2) throw new Error("FF3-1 requires at least 2 symbols.");
  for (const p of plaintexts) {
    if (p.length !== n) throw new Error("Every plaintext in one batch must have the same length.");
    for (const d of p) if (!Number.isInteger(d) || d < 0 || d >= radix) throw new Error("Input contains symbols outside radix domain.");
  }
  const reversedKey = rawKey.slice().reverse();
  const splits = tweaks.map(splitTweak56);
  const u = Math.ceil(n / 2);
  const v = n - u;
  const a = plaintexts.map((p) => p.slice(0, u));
  const b = plaintexts.map((p) => p.slice(u));
  const input = new Uint8Array(16 * count);
  for (let i = 0; i < 8; i += 1) {
    const m = i % 2 === 0 ? u : v;
    const modulus = powBig(BigInt(radix), m);
    for (let k = 0; k < count; k += 1) {
      const w = i % 2 === 0 ? splits[k].tr : splits[k].tl;
      // P = (W xor [i]^4) || [NUM_radix(REV(B))]^12, then AES runs on REV(P).
      const p = new Uint8Array(16);
      p[0] = w[0];
      p[1] = w[1];
      p[2] = w[2];
      p[3] = w[3] ^ i;
      let x = numRev(b[k], radix);
      for (let j = 15; j >= 4; j -= 1) {
        p[j] = Number(x & 0xffn);
        x >>= 8n;
      }
      for (let j = 0; j < 16; j += 1) input[16 * k + j] = p[15 - j];
    }
    // noble refuses a second encrypt() on one instance, so each round gets its own.
    const out = ecb(reversedKey, { disablePadding: true }).encrypt(input);
    for (let k = 0; k < count; k += 1) {
      // S = REV(CIPH(REV(P))); y = NUM(S).
      let y = 0n;
      for (let j = 15; j >= 0; j -= 1) y = (y << 8n) + BigInt(out[16 * k + j]);
      const c = (numRev(a[k], radix) + y) % modulus;
      a[k] = b[k];
      b[k] = strRev(c, m, radix);
    }
  }
  return a.map((left, k) => [...left, ...b[k]]);
}
