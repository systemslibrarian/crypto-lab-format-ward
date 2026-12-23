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
    votes[a ^ a1 ^ knownLeft] += 1;                 // s = A xor A' xor L'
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
    sample = oracle.examples(128)  # the most tweaks the warm-up allows
    known = sample['known']
    half_bits = sample['halfBits']
    tweak_count = sample['tweaks']
    ciphertexts = sample['ciphertexts']
    size = 1 << half_bits
    known_left = known >> half_bits
    # Left-Half Recovery. The cipher adds halves with xor. For each tweak, the
    # left halves A (target) and A' (known) of the two ciphertexts satisfy
    # A xor A' = L xor L' more often than any other value. So each tweak votes
    # for A xor A' xor L', and the most frequent vote is our guess for L.
    votes = [0] * size
    for tweak in range(tweak_count):
        known_cipher_left = ciphertexts[2 * tweak] >> half_bits
        target_cipher_left = ciphertexts[2 * tweak + 1] >> half_bits
        votes[target_cipher_left ^ known_cipher_left ^ known_left] += 1
    # The value with the most votes wins; a tie goes to the smallest value.
    best = max(range(size), key=lambda candidate: (votes[candidate], -candidate))
    # The target shares its right half with the known message.
    recovered = (best << half_bits) | (known & (size - 1))
    return bytes([recovered])
`;

export const PYTHON_LHR_FF3_ATTACK = `def recover(oracle) -> bytes:
    sample = oracle.examples(8192)  # the most tweaks this game allows
    known = sample['known']
    half_bits = sample['halfBits']
    tweak_count = sample['tweaks']
    ciphertexts = sample['ciphertexts']
    size = 1 << half_bits

    # FF3-1 does not use xor. It adds halves modulo 4, and it adds the numbers
    # of the REVERSED halves: the half with bits "ab" counts as 2b + a. So swap
    # the two bits of a half before adding or subtracting.
    def numeral(half: int) -> int:
        return ((half & 1) << 1) | (half >> 1)

    # Left-Half Recovery in FF3-1's own group: for each tweak, A - A' is a little
    # more often L - L' than any other value. Each tweak votes for A - A' + L'.
    known_left = numeral(known >> half_bits)
    votes = [0] * size
    for tweak in range(tweak_count):
        known_cipher_left = numeral(ciphertexts[2 * tweak] >> half_bits)
        target_cipher_left = numeral(ciphertexts[2 * tweak + 1] >> half_bits)
        vote = (target_cipher_left - known_cipher_left + known_left) % size
        votes[vote] += 1
    # The bias is small, so thousands of votes are needed. A tie goes to the smallest value.
    best = max(range(size), key=lambda candidate: (votes[candidate], -candidate))
    # Turn the winning number back into a half (the swap undoes itself) and keep
    # the right half that the target shares with the known message.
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
  // TODO: ask for more tweaks and use the ciphertext pairs to find the target's left half.
  // Placeholder: keep the shared right half and choose one valid left-half guess.
  const knownLeft = known >> halfBits;
  const left = (knownLeft + 1) % M;
  return new Uint8Array([(left << halfBits) | (known & (M - 1))]);
}`;

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    # oracle.examples(q) may be called once per game, with 1 <= q <= 8192
    # (1 <= q <= 128 in the warm-up). It returns a dict:
    #   sample['known']        the known message X' as a number (its "code")
    #   sample['domainBits']   bits in one message: 8 in the warm-up, 4 otherwise
    #   sample['halfBits']     bits in one half: 4 in the warm-up, 2 otherwise
    #   sample['tweaks']       q, the number of tweaks you asked for
    #   sample['ciphertexts']  2q bytes. For tweak t, ciphertexts[2 * t] is the
    #                          ciphertext of X' and ciphertexts[2 * t + 1] is the
    #                          ciphertext of the target X.
    # A code keeps the left half in the high bits:
    #   left = code >> half_bits,  right = code & ((1 << half_bits) - 1)
    sample = oracle.examples(1)
    print(sample)  # look at one answer; remove this line once you ask for many tweaks
    known = sample['known']
    half_bits = sample['halfBits']
    size = 1 << half_bits
    known_left = known >> half_bits
    right = known & (size - 1)  # X and X' share this right half
    # TODO: ask for more tweaks and use the ciphertext pairs to find L,
    # the left half of the target X.
    # Placeholder: one guess at a left half other than L'.
    left = (known_left + 1) % size
    return bytes([(left << half_bits) | right])
`;

const apiHint = "async function attack(oracle) → new Uint8Array([code]), one byte holding the target's code. await oracle.examples(q) → { known, domainBits, halfBits, tweaks, ciphertexts } (call it once). ciphertexts[2t] is the ciphertext of X′ under tweak t, and ciphertexts[2t + 1] is the ciphertext of the target X.";
const pythonApiHint = "def recover(oracle) -> bytes: return bytes([code]), one byte holding the target's code. sample = oracle.examples(q) may be called once. It returns a dict with known, domainBits, halfBits, tweaks and ciphertexts (2q bytes): ciphertexts[2 * t] is the ciphertext of X′ under tweak t, and ciphertexts[2 * t + 1] is the ciphertext of the target X.";

const examplesHint = (max: number, bits: number, fresh: string) =>
  `One call to examples(q) with 1 ≤ q ≤ ${max}. You get the known message X′ = (L′, R), and for each of q different tweaks the ciphertexts of X′ and of the target X = (L, R): ciphertexts[2t] belongs to X′ and ciphertexts[2t + 1] to X. Every message is a ${bits}-bit code with the left half in the high ${bits / 2} bits. You never get ${fresh.startsWith('a new key') ? 'the key, ' : ''}the tweak values or X. Every game draws a new X′, a new L ≠ L′, new tweaks and ${fresh}.`;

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
    metric: { kind: "recovery", explanation: "Recovery success is the share of games in which your one-byte answer equals that game's target X. The 95% Wilson interval is the range of true success rates that agree with this batch." },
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
    "A balanced Feistel cipher with 4 rounds on 8-bit messages. Each half has 4 bits, so it has M = N = 16 possible values, and the rounds combine halves with xor. The round functions are truly random and new for every tweak: this is the ideal model that Bellare, Hoang and Tessaro study. No AES is involved.",
    examplesHint(128, 8, 'new random round functions'),
    {
      source: LHR_XOR_ATTACK,
      title: "Left-Half Recovery with xor",
      prediction: "With q = 128 tweaks: success ≈ 0.746 (q = 32: 0.364; q = 64: 0.528; q = 256 would give 0.933). Baseline 1/(M − 1) = 1/15 ≈ 0.067. Method: the exact chance of each vote for one tweak (the target 0.1211, every other value 0.0586), then sampling for the majority vote. Theorem 5.1 of Bellare, Hoang and Tessaro does not apply here: it needs N^((r−2)/2) ≥ 2M, and 16 < 32.",
      explanation: "With only four rounds the bias toward L ⊕ L′ is large, so a hundred or so tweaks suffice. Try q = 32 and q = 64 and compare the curve with the prediction before moving on to FF3-1.",
    },
  ),
  exercise(
    "mr-ff3-1",
    "ff3-1",
    "FF3-1 at 4 bits: 8 rounds, below the standard’s floor",
    "Real FF3-1 from this page (8 Feistel rounds, AES under the byte-reversed key, 56-bit tweak), run on strings of 4 bits: only 16 possible messages, on purpose far below the 10⁶ values that the 2019 FF3-1 draft required. Each half has two bits, so M = N = 4.",
    examplesHint(8192, 4, 'a new key'),
    {
      source: LHR_FF3_ATTACK,
      title: "Left-Half Recovery in FF3-1’s own group",
      prediction: "With q = 8192 tweaks: success ≈ 0.951. Baseline 1/(M − 1) = 0.333, so the message-recovery advantage is about 0.62. Method: the exact chance of each vote for one tweak with ideal round functions (the target 0.2771 against 0.2615, 0.2615 and 0.2000), then the majority vote over q tweaks, estimated by sampling. This assumes that FF3-1's AES round function behaves like a random function (a PRF); your run tests that assumption.",
      explanation: "Bellare, Hoang and Tessaro (CCS 2016, Section 5) show that A − A′ leans toward L − L′ after any even number of rounds, and that this bias shrinks with every round. One tweak tells you almost nothing, but the same target under thousands of tweaks lets a majority vote find it. The key is never recovered and no codebook is built. The paper's Theorem 5.1 bound is negative at these sizes, so this prediction comes from the exact computation, not from the theorem.",
      extension: {
        source: LHR_FF3_ATTACK.replace("(a - a1 + knownLeft + M) % M", "a ^ a1 ^ knownLeft"),
        title: "Wrong group: xor instead of FF3-1’s addition",
        prediction: "Success ≈ 0.63 averaged over games, between 0.46 and 0.95 depending on which pair (L, L′) the game drew. Not the 0.333 baseline: xor and addition mod 4 agree on some pairs.",
        explanation: "The vote only piles up on the target if it undoes the operation that the cipher really uses. Use Step one a few times and compare your answer with the target in the result: the misses come from pairs (L, L′) where xor and addition mod 4 give different answers.",
      },
    },
  ),
  exercise(
    "mr-random-permutation",
    "random-perm",
    "Null control: an independent random permutation per tweak",
    "Each tweak gets its own uniformly random permutation (shuffle) of the same 16 messages, with the same codes and the same examples(q) interface as the FF3-1 exercise. This ideal cipher has no structure that could leak.",
    examplesHint(8192, 4, 'new random permutations'),
    {
      source: LHR_FF3_ATTACK,
      title: "Control: the same program against an ideal cipher",
      prediction: "Success ≈ 0.334 at q = 8192, the guessing baseline 1/3. The exact chance of each vote for one tweak: every value other than L′ has 4/15 and L′ has 3/15, so the vote cannot single out the target.",
      explanation: "If the FF3-1 result came from the codes or from the way the game draws messages, and not from the cipher, it would show up here too. This control shows that one strategy fails. It is not a proof of security.",
    },
  ),
  exercise(
    "mr-swap-or-not",
    "swap-or-not",
    "Contrast: swap-or-not, 108 rounds",
    "Hoang, Morris and Rogaway’s swap-or-not shuffle (CRYPTO 2012) on 4-bit strings with xor: each round picks a key K, pairs X with K ⊕ X, and swaps them when a round function of max(X, K ⊕ X) says so. 108 rounds with truly random round keys and functions, new for every tweak. Same messages, codes and interface as the FF3-1 exercise.",
    examplesHint(8192, 4, 'new random round keys and functions'),
    {
      source: LHR_FF3_ATTACK,
      title: "The same program against a provable small-domain cipher",
      prediction: "Success ≈ 0.333. Proven ceiling for ANY program at q = 8192: 1/3 + 8192 × 4.6 × 10⁻⁷ ≈ 1/3 + 0.0038 (Theorem 4 of Hoang, Morris and Rogaway for one tweak and two queries, added up over the independent tweaks, plus Proposition 4.1 of Bellare, Hoang and Tessaro). That combination is this lab’s, not either paper’s.",
      explanation: "Swap-or-not is not a Feistel network, and its security proof covers every attacker up to nearly the whole domain. The proof needs many rounds. The swap-or-not table above this Challenge shows this particular attack already failing at around 16 rounds, which is not a reason to use 16.",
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
    goal: 'Write a Python program that finds a hidden message from FF3-1 ciphertexts on a tiny domain, and measure how often it succeeds.',
    heading: "Challenge",
    kicker: "STUDENT-WRITTEN PYTHON",
    intro: "A Feistel cipher on a tiny domain leaks a small bias: the ciphertexts of two related messages are a little more likely to differ in one particular way. One tweak shows almost nothing, but many tweaks add up. Your program turns this bias into a vote that names the hidden message. Then run the same program against two controls that do not have this weakness, where it should fail.",
    rules: "Each game draws a known message X′ = (L′, R) and a hidden target X = (L, R). They share the right half R, and the left half L is a random value other than L′. One call examples(q) gives you X′ and, for each of q new tweaks, the ciphertext of X′ (ciphertexts[2t]) and the ciphertext of X (ciphertexts[2t + 1]). Return exactly one byte that holds the target's code: bytes([code]) in Python, new Uint8Array([code]) in JavaScript. You win when your answer equals X. A random guess at a left half other than L′ wins with probability 1/(M − 1), where M is the number of possible left halves. A second call, a bad q, a wrong return value, an exception or a timeout stops the batch; it is never counted as a loss.",
    runtimeHint: 'Every game runs your program from a fresh start, in a separate worker. One game may take at most 4 seconds; after that the worker is stopped, and the next run starts clean.',
    traceHint: 'Your program never sees the target X, the key or the tweak values. After the game, the result shows the target; the key and the tweaks stay secret. The next game draws new messages and new cipher randomness.',
    languages: ['python', 'javascript'],
    classroom: {
      title: "A classroom experiment",
      steps: [
        "Start with the warm-up. Write the vote, predict success at q = 32, 64 and 128, then run each.",
        "Move to FF3-1. Work out how FF3-1 adds halves (it reverses them first) and predict the q = 8192 success before running.",
        "Run the same code against the random-permutation control and against swap-or-not. Explain why the vote finds the target for FF3-1 but not for these two.",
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
