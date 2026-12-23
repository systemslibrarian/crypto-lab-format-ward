import { mountStudentWorkspace, type StudentExercise } from "crypto-lab-hidden-bit/experiments";
import "crypto-lab-hidden-bit/experiments/style.css";
import { createMrChallenge, type MrConstruction } from "./challenge/mr-challenge.ts";
import { withReading } from './reading.ts';
import { addNativeKitNotice } from './native-kit-notice.ts';

/** Left-Half Recovery in the xor group (the 8-bit warm-up). */
export const LHR_XOR_ATTACK = `async function attack(oracle) {
  const { known, ciphertexts, halfBits, tweaks } = await oracle.examples(128);
  const M = 1 << halfBits;
  const knownLeft = known >> halfBits;
  const votes = new Array(M).fill(0);
  for (let t = 0; t < tweaks; t++) {
    const a1 = ciphertexts[2 * t] >> halfBits;      // known message's left half
    const a = ciphertexts[2 * t + 1] >> halfBits;   // target's left half
    votes[a ^ a1 ^ knownLeft] += 1;                 // s = A - A' + L' in (Z_16, xor)
  }
  let best = 0;                                     // ties go to the lowest value
  for (let s = 1; s < M; s++) if (votes[s] > votes[best]) best = s;
  return new Uint8Array([(best << halfBits) | (known & (M - 1))]); // one-byte code
}`;

/**
 * Left-Half Recovery in FF3-1's own group. FF3-1 adds in the numeral of the
 * REVERSED half, so the two-symbol half "ab" has numeral 2b + a.
 */
export const LHR_FF3_ATTACK = `async function attack(oracle) {
  const { known, ciphertexts, halfBits, tweaks } = await oracle.examples(8192);
  const M = 1 << halfBits;                          // 4 left halves
  // A half is two binary symbols "ab" (a is the higher bit of the code).
  // FF3-1 adds in NUM(REV("ab")) = 2b + a, so swap the two bits.
  const num = h => ((h & 1) << 1) | (h >> 1);
  const unnum = num;                                // the swap is its own inverse
  const knownLeft = num(known >> halfBits);
  const votes = new Array(M).fill(0);
  for (let t = 0; t < tweaks; t++) {
    const a1 = num(ciphertexts[2 * t] >> halfBits);
    const a = num(ciphertexts[2 * t + 1] >> halfBits);
    votes[(a - a1 + knownLeft + M) % M] += 1;      // s = A - A' + L' (mod 4)
  }
  let best = 0;                                     // ties go to the lowest numeral
  for (let s = 1; s < M; s++) if (votes[s] > votes[best]) best = s;
  return new Uint8Array([(unnum(best) << halfBits) | (known & (M - 1))]);
}`;

export const PYTHON_LHR_XOR_ATTACK = `def recover(oracle) -> bytes:
    sample = oracle.examples(128)
    known = sample['known']
    half_bits = sample['halfBits']
    tweak_count = sample['tweaks']
    ciphertexts = sample['ciphertexts']
    size = 1 << half_bits
    known_left = known >> half_bits
    votes = [0] * size
    for tweak in range(tweak_count):
        known_cipher_left = ciphertexts[2 * tweak] >> half_bits
        target_cipher_left = ciphertexts[2 * tweak + 1] >> half_bits
        votes[target_cipher_left ^ known_cipher_left ^ known_left] += 1
    best = max(range(size), key=lambda candidate: (votes[candidate], -candidate))
    recovered = (best << half_bits) | (known & (size - 1))
    return bytes([recovered])
`;

export const PYTHON_LHR_FF3_ATTACK = `def recover(oracle) -> bytes:
    sample = oracle.examples(8192)
    known = sample['known']
    half_bits = sample['halfBits']
    tweak_count = sample['tweaks']
    ciphertexts = sample['ciphertexts']
    size = 1 << half_bits

    def numeral(half: int) -> int:
        return ((half & 1) << 1) | (half >> 1)

    known_left = numeral(known >> half_bits)
    votes = [0] * size
    for tweak in range(tweak_count):
        known_cipher_left = numeral(ciphertexts[2 * tweak] >> half_bits)
        target_cipher_left = numeral(ciphertexts[2 * tweak + 1] >> half_bits)
        vote = (target_cipher_left - known_cipher_left + known_left) % size
        votes[vote] += 1
    best = max(range(size), key=lambda candidate: (votes[candidate], -candidate))
    recovered = (numeral(best) << half_bits) | (known & (size - 1))
    return bytes([recovered])
`;

const starter = `async function attack(oracle) {
  // await oracle.examples(q) may be called once. It returns
  //   { known, domainBits, halfBits, tweaks, ciphertexts }
  // ciphertexts[2t] is the KNOWN message's ciphertext under tweak t and
  // ciphertexts[2t + 1] the TARGET's. Codes put the left half in the high bits.
  const { known, halfBits } = await oracle.examples(1);
  const M = 1 << halfBits;
  // Placeholder: keep the shared right half and choose one valid left-half guess.
  const knownLeft = known >> halfBits;
  const left = (knownLeft + 1) % M;
  return new Uint8Array([(left << halfBits) | (known & (M - 1))]);
}`;

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    # oracle.examples(q) may be called once. It returns a mapping containing
    # known, domainBits, halfBits, tweaks, and paired ciphertext bytes.
    sample = oracle.examples(1)
    known = sample['known']
    half_bits = sample['halfBits']
    size = 1 << half_bits
    # Placeholder: keep the shared right half and choose one valid left half.
    known_left = known >> half_bits
    left = (known_left + 1) % size
    recovered = (left << half_bits) | (known & (size - 1))
    return bytes([recovered])
`;

const apiHint = "async function attack(oracle) → one Uint8Array byte containing the target code. await oracle.examples(q) → { known, domainBits, halfBits, tweaks, ciphertexts } (call once).";
const pythonApiHint = "def recover(oracle) -> bytes returns exactly one byte containing the target code. oracle.examples(q) may be called once and returns a mapping with known, domainBits, halfBits, tweaks, and ciphertexts bytes.";

const examplesHint = (max: number, bits: number) =>
  `One call to examples(q) with 1 ≤ q ≤ ${max}. You get the known message X′ = (L′, R), and for each of q distinct tweaks the ciphertexts of X′ and of the target X = (L, R). Messages are ${bits}-bit codes, left half in the high ${bits / 2} bits. The key, the tweak values and X are never provided. Every game samples a fresh key, fresh tweaks, a fresh X′ and a fresh L ≠ L′.`;

function exercise(
  id: string,
  construction: MrConstruction,
  label: string,
  description: string,
  inputHint: string,
  worked: NonNullable<StudentExercise<Uint8Array>["worked"]>,
): StudentExercise<Uint8Array> {
  return {
    id,
    label,
    description,
    inputHint,
    apiHint,
    metric: { kind: "recovery", explanation: "Recovery success is the fraction of independent games in which the returned one-byte code equals the freshly sampled target. The interval is a 95% Wilson interval for this program under the stated target distribution." },
    card: withReading('challenge', {
      construction: label,
      game: 'Recover the hidden message that shares its right half with a known message, using paired ciphertexts under fresh tweaks.',
      budget: inputHint,
      predict: worked.prediction,
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      ...worked,
      pythonSource: construction === 'feistel-ideal' ? PYTHON_LHR_XOR_ATTACK : PYTHON_LHR_FF3_ATTACK,
      extension: worked.extension ? {
        ...worked.extension,
        pythonSource: PYTHON_LHR_FF3_ATTACK.replace(
          '(target_cipher_left - known_cipher_left + known_left) % size',
          'target_cipher_left ^ known_cipher_left ^ known_left',
        ),
      } : undefined,
    },
    createGame: () => createMrChallenge(construction),
  };
}

export const mrExercises: readonly StudentExercise<Uint8Array>[] = [
  exercise(
    "mr-feistel-ideal",
    "feistel-ideal",
    "Warm-up: ideal 4-round Feistel, 8-bit domain",
    "A balanced Feistel cipher with 4 rounds and uniformly random round functions, fresh for every tweak, on 8-bit messages with xor as the group (M = N = 16). This is the idealised model CL394 analyses; no AES is involved.",
    examplesHint(128, 8),
    {
      source: LHR_XOR_ATTACK,
      title: "Left-Half Recovery with xor",
      prediction: "With q = 128 tweaks: success ≈ 0.746 (q = 32: 0.364; q = 64: 0.528; q = 256 would give 0.933). Baseline 1/(M − 1) = 1/15 ≈ 0.067. Method: exact per-tweak distribution (target 0.1211, every other value 0.0586), then sampling for the vote. CL394’s Theorem 5.1 does not apply here: it needs N^((r−2)/2) ≥ 2M, and 16 < 32.",
      explanation: "With only four rounds the bias toward L ⊕ L′ is large, so a hundred or so tweaks suffice. Try q = 32 and q = 64 and compare the curve with the prediction before moving on to FF3-1.",
    },
  ),
  exercise(
    "mr-ff3-1",
    "ff3-1",
    "FF3-1 at 4 bits: 8 rounds, below the standard’s floor",
    "Real FF3-1 from this page (8 Feistel rounds, AES under the byte-reversed key, 56-bit tweak), run on radix-2 strings of length 4: a 16-point domain, deliberately below the 10⁶-value floor the 2019 FF3-1 draft required. Halves are two symbols each, so M = N = 4.",
    examplesHint(8192, 4),
    {
      source: LHR_FF3_ATTACK,
      title: "Left-Half Recovery in FF3-1’s own group",
      prediction: "With q = 8192 tweaks: success ≈ 0.951. Baseline 1/(M − 1) = 0.333, so the message-recovery advantage is about 0.62. Method: exact per-tweak vote distribution under ideal round functions (target 0.2771 against 0.2615, 0.2615 and 0.2000), then the majority vote over q tweaks estimated by sampling. The AES round function is assumed to behave as a PRF; this run tests that assumption.",
      explanation: "Bellare, Hoang and Tessaro (CCS 2016, CL394 §5) show that A − A′ is biased toward L − L′ after any even number of rounds, with a bias that shrinks with every round. One tweak gives almost nothing, but the same target under thousands of tweaks lets a majority vote find it. The key is never recovered and no codebook is built. Paper’s Theorem 5.1 bound is negative at these parameters, so this prediction comes from the exact computation, not the theorem.",
      extension: {
        source: LHR_FF3_ATTACK.replace("(a - a1 + knownLeft + M) % M", "a ^ a1 ^ knownLeft"),
        title: "Wrong group: xor instead of FF3-1’s addition",
        prediction: "Success ≈ 0.63 averaged over games, between 0.46 and 0.95 depending on which pair (L, L′) the game drew. Not the 0.333 baseline: xor and addition mod 4 agree on some pairs.",
        explanation: "The vote only concentrates if it undoes the operation the cipher actually uses. Compare the per-game records in your export: the misses cluster on the pairs where the two groups disagree.",
      },
    },
  ),
  exercise(
    "mr-random-permutation",
    "random-perm",
    "Null control: an independent random permutation per tweak",
    "Each tweak gets its own uniformly random permutation of the same 16 points, with the same encoding and the same examples(q) interface as the FF3-1 exercise. Nothing about the structure of the cipher leaks.",
    examplesHint(8192, 4),
    {
      source: LHR_FF3_ATTACK,
      title: "Control: the same program against an ideal cipher",
      prediction: "Success ≈ 0.334 at q = 8192, the guessing baseline 1/3. Exact per-tweak vote: each value other than L′ has probability 4/15 and L′ has 3/15, so the vote has nothing to concentrate on.",
      explanation: "If the FF3-1 result came from the encoding or the sampler rather than from the cipher, it would show up here too. This is a failed-strategy control, not a proof of security.",
    },
  ),
  exercise(
    "mr-swap-or-not",
    "swap-or-not",
    "Contrast: swap-or-not, 108 rounds",
    "Hoang, Morris and Rogaway’s swap-or-not shuffle (CRYPTO 2012, CL16264) on 4-bit strings with xor: each round picks a key K, pairs X with K ⊕ X, and swaps them when a round function of max(X, K ⊕ X) says so. 108 rounds with uniformly random round keys and functions, fresh per tweak. Same domain, encoding and interface as the FF3-1 exercise.",
    examplesHint(8192, 4),
    {
      source: LHR_FF3_ATTACK,
      title: "The same program against a provable small-domain cipher",
      prediction: "Success ≈ 0.333. Proven ceiling for ANY program at q = 8192: 1/3 + 8192 × 4.6 × 10⁻⁷ ≈ 1/3 + 0.0038 (CL16264 Theorem 4 per tweak at two queries, summed over independent tweaks, plus CL394 Proposition 4.1). That combination is this lab’s, not either paper’s.",
      explanation: "Swap-or-not is not a Feistel network, and its security proof covers every adversary up to nearly the whole domain. The proof needs many rounds; the panel below shows this particular attack already failing at around 16 rounds, which is not a reason to use 16.",
    },
  ),
];

export function mountMrChallenge(): void {
  const panel = document.getElementById('challenge');
  if (!panel) throw new Error('The Challenge section is missing.');
  mountStudentWorkspace(panel, {
    exercises: mrExercises,
    kind: 'Recover',
    level: 'Advanced',
    goal: 'Write a message-recovery attack in Python and measure when tiny-domain Feistel structure reveals the hidden code.',
    heading: "Challenge",
    kicker: "STUDENT-WRITTEN PYTHON",
    intro: "Turn a small statistical bias into a complete message-recovery program, then compare the result across four constructions with the same interface. The vulnerable cases show why a tiny format and repeated chosen-tweak access can matter; the controls keep that conclusion scoped to the measured toy games.",
    rules: "Each game samples a known message X′ = (L′, R) and a target X = (L, R) that share the right half, with L uniform over the left halves other than L′. One call examples(q) returns X′ and both ciphertexts under each of q distinct fresh tweaks. Return exactly one byte containing the target code: Python bytes or JavaScript Uint8Array. A win means the answer equals X exactly, and uninformed valid guessing succeeds with probability 1/(M − 1). An invalid call, second call, wrong return value, exception or timeout aborts the batch instead of counting as a loss.",
    runtimeHint: 'Every game uses a fresh isolated execution context. Python runs in a dedicated worker with an external deadline; a timeout terminates that worker, and a later attempt starts clean.',
    traceHint: 'The target, key, and tweak values remain private until the answer is committed. The next game samples fresh messages and construction state.',
    languages: ['python', 'javascript'],
    classroom: {
      title: "A classroom experiment",
      steps: [
        "Start with the warm-up. Write the vote, predict success at q = 32, 64 and 128, then run each.",
        "Move to FF3-1. Work out how FF3-1 adds halves (it reverses them first) and predict the q = 8192 success before running.",
        "Run the same code against the random-permutation control and against swap-or-not. Explain why one difference matters and the other does not.",
        "Report every batch, the baseline 1/(M − 1), and the gap between a measured success rate and a security proof.",
      ],
      handIn: "Submit your code, predictions, exported JSON, batch history, Wilson intervals and a paragraph on what this toy domain does and does not say about FF3-1 at its intended sizes.",
      link: { href: "https://github.com/systemslibrarian/crypto-lab-format-ward/blob/main/docs/attack-challenge.md", label: "Instructor and student worksheet" },
    },
    defaultTrials: 50,
    maxTrials: 500,
    pythonKit: { href: 'format-ward-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: "format-ward-message-recovery-experiment.json",
    onMount: addNativeKitNotice,
  });
}
