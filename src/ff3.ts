/**
 * FF3-1 — implemented here as a teaching exhibit of a BROKEN mode. Do not
 * lift this into production.
 *
 * Status: FF3-1 was introduced in the initial public draft of SP 800-38G
 * Rev. 1 (Feb 2019) as a patch to FF3 — the tweak shrank from 64 to 56 bits in
 * response to Durak-Vaudenay (CRYPTO 2017). It was never published in a final
 * NIST standard. The 2nd public draft of Rev. 1 (3 Feb 2025) then REMOVED both
 * FF3 and FF3-1, leaving FF1 as the only specified method. NIST's stated
 * reason: "Beyne described a weakness in the tweak schedule that affected both
 * FF3 and FF3-1 but not FF1."
 *
 * The break is Beyne, "Linear Cryptanalysis of FF3-1 and FEA" (CRYPTO 2021).
 * It targets the alternating round-tweak schedule below — note how splitTweak56
 * derives a fixed (tl, tr) pair and ff3_1Encrypt alternates them across rounds,
 * XORing in only the round index. That regularity, not the tweak's length, is
 * the weakness; shrinking the tweak never addressed it. The paper's N is the
 * Feistel half-size and N^2 the domain, so its worked example — FF3-1 at
 * N = 1000, i.e. a 10^6-value domain — is distinguishable from an ideal
 * tweakable block cipher with advantage >= 1/10 using about 2^23 encryption
 * queries. That is the Rev. 1 floor itself, not a domain below it.
 *
 * Kept runnable so the page can show a broken construction beside a sound one.
 */
import { MIN_DOMAIN_SIZE, SymbolArray } from "./ff1";

const ZERO_IV = new Uint8Array(16);

function ensureCrypto(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto SubtleCrypto is required.");
  }
  return globalThis.crypto.subtle;
}

function mod(a: bigint, n: bigint): bigint {
  return ((a % n) + n) % n;
}

function powBigInt(base: bigint, exp: number): bigint {
  let out = 1n;
  for (let i = 0; i < exp; i += 1) {
    out *= base;
  }
  return out;
}

function numRadix(values: SymbolArray, radix: number): bigint {
  const r = BigInt(radix);
  let out = 0n;
  for (const d of values) {
    out = out * r + BigInt(d);
  }
  return out;
}

function strRadix(value: bigint, m: number, radix: number): SymbolArray {
  const r = BigInt(radix);
  const out = new Array<number>(m).fill(0);
  let x = value;
  for (let i = m - 1; i >= 0; i -= 1) {
    out[i] = Number(x % r);
    x /= r;
  }
  return out;
}

function reverse<T>(arr: T[]): T[] {
  return arr.slice().reverse();
}

function reverseBytes(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(Array.from(bytes).reverse());
}

function numRev(values: SymbolArray, radix: number): bigint {
  return numRadix(reverse(values), radix);
}

function strRev(value: bigint, m: number, radix: number): SymbolArray {
  return reverse(strRadix(value, m, radix));
}

function bigintToBytesBE(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let x = value;
  for (let i = length - 1; i >= 0; i -= 1) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let out = 0n;
  for (const b of bytes) {
    out = (out << 8n) + BigInt(b);
  }
  return out;
}

function xor4(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i += 1) {
    out[i] = a[i] ^ b[i];
  }
  return out;
}

async function aesEncryptFirstBlock(key: CryptoKey, iv: Uint8Array, block: Uint8Array): Promise<Uint8Array> {
  const subtle = ensureCrypto();
  const encrypted = await subtle.encrypt(
    { name: "AES-CBC", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(block)
  );
  return new Uint8Array(encrypted).slice(0, 16);
}

/**
 * Minimum domain size — see MIN_DOMAIN_SIZE in ./ff1.
 *
 * The original SP 800-38G (2016) required only radix^minlen >= 100 and merely
 * recommended 1,000,000. Draft SP 800-38G Rev. 1 — the revision that defines
 * FF3-1 at all — makes 1,000,000 a requirement, following Durak-Vaudenay and
 * Hoang-Tessaro-Trieu. Math.pow loses precision / overflows to Infinity for
 * large n, so the check is done with BigInt.
 */
function validateFf3DomainSize(radix: number, n: number): void {
  if (!Number.isInteger(radix) || radix < 2 || radix > 65536) {
    throw new Error("Radix must be an integer in [2, 65536].");
  }
  const base = BigInt(radix);
  const limit = 1n << 96n;
  let maxHalfLength = 0;
  for (let size = base; size <= limit; size *= base) maxHalfLength++;
  if (n > 2 * maxHalfLength) {
    throw new Error(`FF3-1 accepts at most ${2 * maxHalfLength} symbols at radix ${radix}.`);
  }

  if (powBigInt(BigInt(radix), n) < MIN_DOMAIN_SIZE) {
    throw new Error(
      `Domain too small: ${radix}^${n} is below the Draft SP 800-38G Rev. 1 ` +
        `minimum of 1,000,000 (radix^minlen >= 10^6). The original SP 800-38G ` +
        `allowed 100; Rev. 1 raised it because small domains fall to codebook ` +
        `recovery and to the Durak-Vaudenay / Hoang-Tessaro-Trieu attacks.`
    );
  }
}

function validateDomain(radix: number, values: SymbolArray): void {
  if (radix < 2 || radix > 65536) {
    throw new Error("Radix must be in [2, 65536].");
  }
  for (const d of values) {
    if (!Number.isInteger(d) || d < 0 || d >= radix) {
      throw new Error("Input contains symbols outside radix domain.");
    }
  }
}

function splitTweak56(
  tweak56: Uint8Array<ArrayBufferLike>
): { tl: Uint8Array; tr: Uint8Array } {
  if (tweak56.length !== 7) {
    throw new Error("FF3-1 tweak must be exactly 7 bytes (56 bits).");
  }

  const tl = new Uint8Array([tweak56[0], tweak56[1], tweak56[2], tweak56[3] & 0xf0]);
  const tr = new Uint8Array([tweak56[4], tweak56[5], tweak56[6], (tweak56[3] & 0x0f) << 4]);
  return { tl, tr };
}

function uint32be(value: number): Uint8Array {
  return new Uint8Array([
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff
  ]);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

async function ff3RoundY(
  key: CryptoKey,
  w: Uint8Array,
  i: number,
  right: SymbolArray,
  radix: number
): Promise<bigint> {
  const p = new Uint8Array(16);
  const iBytes = uint32be(i);
  p.set(xor4(w, iBytes), 0);
  p.set(bigintToBytesBE(numRev(right, radix), 12), 4);

  const revP = reverseBytes(p);
  const block = await aesEncryptFirstBlock(key, ZERO_IV, revP);
  return bytesToBigIntBE(reverseBytes(block));
}

export async function ff3_1Encrypt(
  key: CryptoKey,
  radix: number,
  plaintext: SymbolArray,
  tweak56: Uint8Array<ArrayBufferLike>
): Promise<SymbolArray> {
  validateFf3DomainSize(radix, plaintext.length);
  return ff3_1EncryptUnchecked(key, radix, plaintext, tweak56);
}

/**
 * FF3-1 encryption WITHOUT the SP 800-38G Rev. 1 minimum-domain guard. This
 * exists only for the codebook-recovery attack exhibit: a real attacker does
 * not honour NIST's ≥10^6 rule, and demonstrating the small-domain break
 * requires operating the cipher exactly where the standard forbids it. Never
 * use this for anything but the attack demo — ff3_1Encrypt is the checked
 * entry point.
 */
export async function ff3_1EncryptUnchecked(
  key: CryptoKey,
  radix: number,
  plaintext: SymbolArray,
  tweak56: Uint8Array<ArrayBufferLike>
): Promise<SymbolArray> {
  validateDomain(radix, plaintext);
  const n = plaintext.length;
  if (n < 2) {
    throw new Error("FF3-1 requires at least 2 symbols.");
  }

  const { tl, tr } = splitTweak56(tweak56);
  const u = Math.ceil(n / 2);
  const v = n - u;

  let a = plaintext.slice(0, u);
  let b = plaintext.slice(u);

  for (let i = 0; i < 8; i += 1) {
    const m = i % 2 === 0 ? u : v;
    const w = i % 2 === 0 ? tr : tl;
    const y = await ff3RoundY(key, w, i, b, radix);
    const modulus = powBigInt(BigInt(radix), m);
    const c = mod(numRev(a, radix) + y, modulus);
    const cArr = strRev(c, m, radix);
    a = b;
    b = cArr;
  }

  return [...a, ...b];
}

export async function ff3_1Decrypt(
  key: CryptoKey,
  radix: number,
  ciphertext: SymbolArray,
  tweak56: Uint8Array<ArrayBufferLike>
): Promise<SymbolArray> {
  validateDomain(radix, ciphertext);
  const n = ciphertext.length;
  if (n < 2) {
    throw new Error("FF3-1 requires at least 2 symbols.");
  }
  validateFf3DomainSize(radix, n);

  const { tl, tr } = splitTweak56(tweak56);
  const u = Math.ceil(n / 2);
  const v = n - u;

  let a = ciphertext.slice(0, u);
  let b = ciphertext.slice(u);

  for (let i = 7; i >= 0; i -= 1) {
    const m = i % 2 === 0 ? u : v;
    const w = i % 2 === 0 ? tr : tl;
    const y = await ff3RoundY(key, w, i, a, radix);
    const modulus = powBigInt(BigInt(radix), m);
    const c = mod(numRev(b, radix) - y, modulus);
    const cArr = strRev(c, m, radix);
    b = a;
    a = cArr;
  }

  return [...a, ...b];
}
