/** Test-only: a reproducible byte source that records every draw, in order. */
import { createCipheriv, createHash } from "node:crypto";
import type { MrPlatform } from "./mr-challenge";

export function seededPlatform(seed: string): MrPlatform & { draws: Uint8Array[] } {
  // AES-256-CTR keystream under a key derived from the seed: fast and deterministic.
  const key = createHash("sha256").update(seed).digest();
  const stream = createCipheriv("aes-256-ctr", key, Buffer.alloc(16));
  const draws: Uint8Array[] = [];
  return {
    draws,
    randomBytes(length: number) {
      const out = new Uint8Array(stream.update(Buffer.alloc(length)));
      draws.push(out.slice());
      return out;
    },
  };
}
