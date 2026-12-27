# crypto-lab-format-ward

## What It Is

Format Ward is a browser demo of format-preserving encryption using FF1 and FF3-1 with AES-256 rounds in a Feistel Network construction. It addresses cases where sensitive identifiers must be encrypted without changing length or allowed character set, so fields that enforce only length and alphabet can store the result. A separate checksum or business-rule validator can still reject it. The demo opens with a zero-config "Start here" step — one input, one Encrypt button, a live plaintext-vs-ciphertext comparison, and a tweak toggle — so the core idea (shape is preserved, the tweak diversifies) lands before any key management appears. It then includes full encrypt and decrypt flows for PAN-like numbers, masked SSN/phone/ZIP formats, and a custom alphabet panel. The final Challenge lets students write a Python message-recovery attack and measure it against FF3-1 and two controls. This is a symmetric-key model, so the same secret key material is required to decrypt what was encrypted.

**Standardization status, up front: FF3-1 was never finalized and has been removed from the current revision draft.** The 2nd public draft of NIST SP 800-38G Rev. 1 (3 February 2025) removes FF3 and FF3-1 entirely, leaving FF1 as the only format-preserving method that draft specifies. The finished 2016 text still contains original FF3; FF3-1 existed only in the 2019 draft. This demo keeps FF3-1 runnable *as an exhibit* — it is the more interesting half of the lesson, because seeing how a small-domain cipher gets broken teaches more than seeing one work. See "Standardization status" below, and the Scope section at the top of the live page.

## When to Use It

This demo is for learning what format-preserving encryption is, why it is structurally hard, and why FF3-1 did not survive. It is not a recommendation to deploy FPE.

- Understanding the small-domain problem: why a six-digit decimal domain has only 1,000 possible values per three-digit half, and why the domain, permitted queries, and tweak model matter when interpreting security bounds.
- Reading the cryptanalysis: the demo names the three papers that moved the standard (Durak-Vaudenay 2017, Hoang-Tessaro-Trieu 2018, Beyne 2021) and states what each actually claims, so the citations are checkable rather than folklore.
- Evaluating an existing FPE deployment: if you already run FF3-1 in production, the Scope section states what is now known about it and what to migrate to.
- Custom in-domain identifiers: the custom alphabet flow demonstrates FF1 over non-decimal symbol sets while preserving exact message length.
- Do NOT use FF3-1 in new systems: NIST removed it from Draft SP 800-38G Rev. 1 after Beyne's linear cryptanalysis of its tweak schedule.
- FF1 and FF3-1 by themselves provide confidentiality only. The live page's Scope section explains authenticated encryption and tokenization alternatives.
- Do NOT treat this as production tokenization — it is a browser teaching demo, not a hardened key-management or data-protection system.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-format-ward](https://systemslibrarian.github.io/crypto-lab-format-ward/)**

The demo supports encrypt and decrypt flows and shows round-trip outputs so you can verify reversibility directly in the browser. The comparison panel shows FF1 and historical FF3-1 outputs side by side so you can check their lengths and alphabets. Each displayed time covers one encryption with the current inputs in this browser. A speed comparison requires repeated measurements under controlled conditions. The separate PAN panel reports Luhn checks for its ciphertexts. Exposed controls include AES-256 key generation, FF1 tweak fields, FF3-1 14-hex-character tweak fields, plaintext/format selectors, and custom alphabet input.

The masked-format panel trims outer whitespace before checking an identifier.
It preserves the positions of its internal hyphens and returns the trimmed value on decryption.

The page opens with a **Scope** section that states the standardization status before any interactive panel: a dated timeline from SP 800-38G (2016) through the 2nd public draft of Rev. 1 (February 2025) that removes FF3 and FF3-1, an explanation of *why* small-domain ciphers are hard (finite codebook, weak Feistel halves, and the tweak schedule that Beyne's attack targets), and a "what to use instead" list.

A progressive on-ramp and three teaching exhibits go further than the standard FPE black box:

1. **Start here — the whole idea in one encrypt**: a minimal first contact with no keys or hex. Type a 16-digit number, press Encrypt, and see the ciphertext side by side with the plaintext, annotated with length and character set. The Luhn badge reports a separate checksum result for each value. Both `4111111111111111` and `4111111111111112` fit the 16-digit format, but only the first passes Luhn. These are worksheet examples, not an encryption pair. Use the toggle to compare the empty tweak with one fixed public example tweak reused on every checked run. The toggle reruns the same plaintext after you press Encrypt. Editing the plaintext clears the evidence and requires another press. Different tweaks can produce the same ciphertext. Keys, FF3-1, and raw tweak-hex fields are deferred to a collapsed "Advanced" note and the panels below.
2. **Inside FF1 — Feistel Round Walkthrough**: traces a real encryption through all 10 rounds. The stepper counts rounds 1 through 10 and shows the corresponding specification index i = 0 through 9. Beyond the full state table, it adds (a) a plain-language gloss of the split parameters n/u/v/b/d, (b) a "Watch the swap" stage that animates the A | B halves round by round with changed digits pulsing and a step/play control, and (c) a "Zoom into one round" mini-pipeline that shows exactly how Y is produced — B's digits → packed bytes → the AES round function (CBC-MAC) → the temporary byte string S → Y → the `(A + Y) mod r^m` addition rendered as a real column sum with the modular wrap struck through. The worked sum uses the live trace. The remainder keeps the rightmost `m` decimal digits, including leading zeros. With an odd input length, `m` alternates between the initial left width `u` at even indices and the initial right width `v` at odd indices. See [NIST SP 800-38G §6.1, Algorithm 7, step 6](https://doi.org/10.6028/NIST.SP.800-38G).
3. **Failure Lab — Why FPE Still Leaks**: three interactive demos that make the security caveats concrete — (a) the equality leak (same plaintext + same key + same tweak → same ciphertext. The display counts distinct repeated ciphertext values and the rows they occupy separately. Linking those counts to specific plaintext values requires additional information), (b) the two-tweak comparison (flip the low bit of the first displayed tweak byte, then count and underline differences in that one ciphertext pair. The expected 90% change rate applies to independent uniform decimal strings), and (c) a domain-size calculator that reports two separate boundaries: whether enumeration fits this page's 100,000-query teaching budget, and whether the parameters clear the Draft SP 800-38G Rev. 1 floor of radix^minlen >= 1,000,000 that this demo enforces. Neither boundary is a security theorem. (The Panel 2 postal-code option sits just under the standards floor at 10^5 and is deliberately kept as a rejection exhibit.)
4. **Challenge — recover the hidden message**: write `def recover(oracle) -> bytes:` in the shared Python runner, predict the success rate, and compare the same left-half vote across an ideal Feistel warm-up, real tiny-domain FF3-1, an independent random-permutation control, and swap-or-not. The Python kit mirrors the browser game for home practice. Run only your own or trusted Python files. The native kit runs them with your local account’s permissions.

An inline glossary near the top of the page defines radix, tweak, domain, Feistel network, round function, and equality leak so the jargon does not stand between the reader and the demo.

## What Can Go Wrong

- Beyne’s FF3-1 result is specific to its query model. The linear cryptanalysis (CRYPTO 2021) distinguishes FF3-1 on six-digit decimal values from an ideal tweakable block cipher with advantage at least 1/10 using about 2^23 encryption queries, and NIST dropped the mode from its second public draft. The query count is not a laptop benchmark. In the paper N is the Feistel half-size and N^2 the domain, so that worked example (N = 1000) is a 10^6-value domain — exactly the floor Rev. 1 would later make a requirement, not something below it. Note the common misattribution: Durak-Vaudenay (2017) broke FF3, the 64-bit-tweak original, and FF3-1 was the *response* to that paper — citing it as the reason FF3-1 is unsafe gets the history backwards.
- Invalid FF3-1 tweak length: FF3-1 requires a 56-bit tweak (7 bytes or 14 hex characters). The lab rejects other lengths before returning ciphertext.
- Small-domain leakage risk: small or highly structured domains can make guessing and statistical recovery materially easier for format-preserving modes.
- Deterministic equality leakage from key and tweak reuse: reusing the same key and tweak over repeated identifiers can reveal when plaintext values repeat.
- Alphabet-to-symbol mapping implementation bugs: if an input character is outside the declared alphabet or mapping is inconsistent, encryption fails or yields invalid in-domain behavior.

The browser checks one FF1 AES-256 encryption against [NIST FF1 Sample #8](https://csrc.nist.gov/csrc/media/projects/cryptographic-standards-and-guidelines/documents/examples/ff1samples.pdf#page=76) and one historical FF3-1 AES-128 encryption against the [ACVP example, tg1/tc1](https://pages.nist.gov/ACVP/draft-celi-acvp-symmetric.html). The interactive comparison uses AES-256 for both modes. The two example checks do not constitute NIST validation.

## Standardization status

| Date | Document | What it says |
|---|---|---|
| 2016 (updated in August) | [SP 800-38G](https://csrc.nist.gov/pubs/sp/800/38/g/upd1/final) — **final**, still the last finished text | Specifies **FF1** and **FF3**. Domain floor only radix^minlen >= 100; 10^6 merely recommended. |
| Feb 2019 | SP 800-38G Rev. 1, initial public draft | Cuts FF3's tweak from 64 to 56 bits and renames it **FF3-1**, responding to Durak-Vaudenay. FF3-1 has therefore only ever existed inside a draft. |
| Feb 2025 | [SP 800-38G Rev. 1, 2nd public draft](https://csrc.nist.gov/pubs/sp/800/38/g/r1/2pd) — **current** | **Removes FF3 and FF3-1.** NIST: "The encryption method FF3 is no longer specified", because "Beyne described a weakness in the tweak schedule that affected both FF3 and FF3-1 but not FF1." Abstract now reads "This recommendation specifies the FF1 method" — singular. Also makes radix^minlen >= 1,000,000 a *requirement*, and disallows both the inverse AES cipher function and floating-point arithmetic. Comments closed 4 April 2025. |

The 2016 final recommendation still lists the original FF3. The later research prompted NIST to drop both variants from the current revision draft. This code enforces the proposed minimum of one million possible values. Meeting that parameter floor alone gives no security guarantee for a use case. FF3-1 also limits each half to a 96-bit numeral, so at radix 10 its maximum input is 56 digits.

The cryptanalysis, with what each paper actually claims:

- [Durak & Vaudenay, CRYPTO 2017](https://eprint.iacr.org/2017/521) — *Breaking the FF3 Format-Preserving Encryption Standard Over Small Domains.* Against a Feistel half-domain of size N, message recovery in about N^(11/6) chosen plaintexts and N^5 time. Breaks **FF3**.
- [Hoang, Tessaro & Trieu, CRYPTO 2018](https://eprint.iacr.org/2018/556) — *The Curse of Small Domains: New Attacks on Format-Preserving Encryption.* Parameter-dependent, multi-target known-plaintext message recovery against **both FF1 and FF3**, using ciphertexts under many known tweaks. The paper's most feasible concrete examples use tiny domains such as 8-bit strings or two decimal digits. It informed NIST's stronger minimum, but does not prove one million is a sharp safe/unsafe boundary. The browser's fixed-tweak codebook enumeration is a different generic attack.
- [Beyne, CRYPTO 2021](https://doi.org/10.1007/978-3-030-84242-0_3) — *Linear Cryptanalysis of FF3-1 and FEA.* Attacks the alternating round-tweak schedule, not the tweak size. Against a Feistel half-size N (domain N^2), FF3-1 at N = 1000 — a 10^6-value domain — is distinguishable from an ideal tweakable block cipher with advantage >= 1/10 using about 2^23 encryption queries. The paper reports partial message recovery separately from that distinguishing estimate. NIST cites the tweak-schedule weakness when explaining the removal in its second public draft.

## Real-World Usage

- OpenText Voltage SecureData: this platform documents deployment of NIST-style format-preserving encryption to protect structured enterprise fields.
- Protegrity data protection platform: Protegrity materials describe FPE-based protection and tokenization patterns for regulated structured data.
- Bouncy Castle cryptography library: production JVM systems can access FF1 and FF3-1 implementations. Library availability does not make FF3-1 a final NIST standard.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-format-ward
cd crypto-lab-format-ward
npm install
npm run dev
```

## Paper-derived format reidentification exhibit

The separate format-leakage panel follows Boesgaard and Larsen,
[Format-Preserving Encryption Creates a Privacy Attack Surface for Re-Identification](https://eprint.iacr.org/2026/993),
§3.1–3.2. Eight invented name/city records are encrypted with real FF1 over all
letters in each field, preserving space positions. Every field uses a fresh tweak
and release rows are shuffled. A keyless matcher receives only ciphertext strings
and the synthetic auxiliary roster; it filters by name length, name word lengths,
or joint name/city shape. The UI computes candidate sets and Shannon leakage for
an explicitly uniform prior. It never substitutes the paper's population rates.

The default control encrypts fixed 128-byte padded records with fresh AES-GCM
nonces. Its format view leaves all eight candidates possible. This demonstrates
removal of one format distinction, not anonymity against other metadata. Unique
matches are claims only about the declared complete roster, not proof of identity
in a real or incomplete population. No FF1 key recovery is claimed.

Validation: 76 unit tests and 82 browser/accessibility tests, including desktop
and 380px scans of the padded, FF1, disclosure, retired, Challenge, and Further
reading states in both palettes. Run
`node tools/check-format-mutations.mjs` for successful-build assertion mutations
of matching, leakage arithmetic and the negative identity claim, with exact
source/bundle restoration. Existing vector and codebook checks remain unchanged.


## Challenge: small-domain message recovery

Students write a Python program that recovers a hidden message from FF3-1 on a
16-point domain, using only a known message and the ciphertexts of both messages
under many tweaks: the Left-Half Recovery attack of Bellare, Hoang and Tessaro
(CCS 2016, doi:10.1145/2976749.2978390). The program runs in the shared Crypto Lab
student runner (`crypto-lab-hidden-bit`, pinned at a reviewed commit). It meets four
constructions through one interface: an ideal 4-round Feistel warm-up, real FF3-1,
a random-permutation null control, and 108-round swap-or-not (Hoang, Morris and
Rogaway, CRYPTO 2012, doi:10.1007/978-3-642-32009-5_1). A separate panel computes
exactly how the attack's per-tweak signal fades as swap-or-not rounds increase,
beside Theorem 4's proven bound.

Each game draws a known message X′ = (L′, R) and a hidden target X = (L, R) with
L ≠ L′. The program calls `sample = oracle.examples(q)` once (q up to 128 in the
warm-up, up to 8192 otherwise) and gets `known`, `domainBits`, `halfBits`, `tweaks`
and `ciphertexts`, where `ciphertexts[2 * t]` is the ciphertext of X′ under tweak t
and `ciphertexts[2 * t + 1]` the ciphertext of X. It returns `bytes([code])`, one
byte holding the code of X with the left half in the high bits, and wins when that
equals X. A random guess at a left half other than L′ wins with probability
1/(M − 1): 1/15 in the warm-up, 1/3 otherwise. Predicted results for the worked
Left-Half Recovery vote: about 0.746 in the warm-up at q = 128, about 0.951 on FF3-1
at q = 8192, and the 1/3 baseline against the random-permutation control and
swap-or-not.

The challenge runs FF3-1 below the minimum domain in the 2019 initial public
draft. Its results apply to the classroom parameters. The game, the predictions and their
methods, and the checker's 26 tested mutations are in
[docs/attack-challenge.md](docs/attack-challenge.md). The challenger uses a batched
synchronous FF3-1 built on `@noble/ciphers` AES-ECB, because a game needs 16,384
encryptions. Tests hold it to the ACVP FF3-1 vectors and to the page's WebCrypto
FF3-1.

The browser defaults to Python and retains JavaScript only as this lab's permitted
comparison toggle. The downloadable `python/` kit contains the oracle,
`run_game.py`, starters, worked solutions, shared fixtures, and tests. As on the
page, the classroom interface exposes `oracle.examples`. In the native kit,
`run_game.py` keeps the game state in a separate process from the student's
program. The Python file you select runs with your local account's file and
network permissions. Run only your own or trusted Python files.
Install the maintained `cryptography` package for its AES implementation; the kit
does not hand-roll AES.

## Build & Verify

```bash
npm ci
npm test
npm run build
npm run test:a11y
npm run test:student-mutations
uv run --with cryptography==51.0.1 python -m unittest discover -s python/tests
```

The unit count and browser count are recorded from each release run rather than
hard-coded here. The browser gate builds before serving and scans the production
bundle in both themes.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Format-preserving encryption as a primitive.** Mihir Bellare, Thomas Ristenpart, Phillip Rogaway and Till Stegers, “Format-Preserving Encryption,” Selected Areas in Cryptography – SAC 2009, 2009, pp. 295–312. [doi:10.1007/978-3-642-05445-7_19](https://doi.org/10.1007/978-3-642-05445-7_19). The paper named for the primitive this lab demonstrates, with security definitions for it: read it for the goal that the Start here exhibit shows, a 16-digit value that encrypts to another 16-digit value.
- **Scope and standard history.** Morris Dworkin, “Recommendation for Block Cipher Modes of Operation: Methods for Format-Preserving Encryption,” NIST Special Publication 800-38G, 2016. [doi:10.6028/nist.sp.800-38g](https://doi.org/10.6028/nist.sp.800-38g). Sections 4–6 define the FF1 and FF3 interfaces, parameters, and minimum-domain requirement used by the scope timeline.
- **Scope and standard history.** F. Betül Durak and Serge Vaudenay, “Breaking the FF3 Format-Preserving Encryption Standard over Small Domains,” Advances in Cryptology – CRYPTO 2017, 2017, pp. 679–707. [doi:10.1007/978-3-319-63715-0_23](https://doi.org/10.1007/978-3-319-63715-0_23). Sections 3–4 explain why small FF3 domains and many chosen tweaks expose structure and motivate the later parameter revision.
- **Small-domain attacks and swap-or-not.** Viet Tung Hoang, Stefano Tessaro and Ni Trieu, “The Curse of Small Domains: New Attacks on Format-Preserving Encryption,” Advances in Cryptology – CRYPTO 2018, 2018, pp. 221–251. [doi:10.1007/978-3-319-96884-1_8](https://doi.org/10.1007/978-3-319-96884-1_8). Sections 3–5 give multi-target attacks on small-domain Feistel FPE and the query/round limits summarized in this contrast.
- **Small-domain attacks and swap-or-not.** Tim Beyne, “Linear Cryptanalysis of FF3-1 and FEA,” Advances in Cryptology – CRYPTO 2021, 2021, pp. 41–69. [doi:10.1007/978-3-030-84242-0_3](https://doi.org/10.1007/978-3-030-84242-0_3). Sections 3–5 derive linear distinguishers for FF3-1 and make clear that a result on a tiny classroom domain is parameter-specific.
- **Format re-identification.** Martin Staal Boesgaard and Markus Juhl Larsen, “Format-Preserving Encryption Creates a Privacy Attack Surface for Re-Identification,” Cryptology ePrint Archive, Paper 2026/993, 2026. [Official source (no DOI)](https://eprint.iacr.org/2026/993). Sections 3.1–3.2 analyze how format and auxiliary information can narrow records without decrypting them; the lab uses an invented roster rather than importing the paper’s empirical rates.
- **Challenge.** Mihir Bellare, Viet Tung Hoang and Stefano Tessaro, “Message-Recovery Attacks on Feistel-Based Format Preserving Encryption,” Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security, 2016, pp. 444–455. [doi:10.1145/2976749.2978390](https://doi.org/10.1145/2976749.2978390). Sections 4–5 define the chosen-tweak message-recovery game and Left-Half Recovery vote implemented by the four exercises.
- **Small-domain attacks and swap-or-not; Challenge.** Viet Tung Hoang, Ben Morris and Phillip Rogaway, “An Enciphering Scheme Based on a Card Shuffle,” Advances in Cryptology – CRYPTO 2012, 2012, pp. 1–13. [doi:10.1007/978-3-642-32009-5_1](https://doi.org/10.1007/978-3-642-32009-5_1). Figure 1 defines swap-or-not, and Theorem 4 supplies the per-tweak security bound recomputed by the table and Challenge control.
- **Small-domain attacks and swap-or-not.** Viet Tung Hoang, David Miller and Ni Trieu, “Attacks only Get Better: How to Break FF3 on Large Domains,” Advances in Cryptology – EUROCRYPT 2019, 2019, pp. 85–116. [doi:10.1007/978-3-030-17656-3_4](https://doi.org/10.1007/978-3-030-17656-3_4). Sections 3–5 develop FF3 slide attacks at larger domains; the page lists them as work this toy browser experiment cannot reproduce.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Regex Veil — FTE](https://systemslibrarian.github.io/crypto-lab-fte/)
- [Iron Letter](https://systemslibrarian.github.io/crypto-lab-iron-letter/)
- [AES Modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/)
- [Envelope KMS](https://systemslibrarian.github.io/crypto-lab-envelope-kms/)
- [Shadow Vault](https://systemslibrarian.github.io/crypto-lab-shadow-vault/)
- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)

<!-- END GENERATED RELATED DEMOS -->

### How the related labs connect to this one

- [crypto-lab-iron-letter](https://systemslibrarian.github.io/crypto-lab-iron-letter/) — ECIES / RSA-OAEP / AES-256-GCM, hybrid encryption for the same data-protection space.
- [crypto-lab-aes-modes](https://systemslibrarian.github.io/crypto-lab-aes-modes/) — AES-GCM provides authenticated encryption. AES-CBC by itself provides confidentiality only.
- [crypto-lab-envelope-kms](https://systemslibrarian.github.io/crypto-lab-envelope-kms/) — AES key wrap and DEK/KEK key rotation for managing the keys FPE depends on.
- [crypto-lab-chacha20-stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/) — ChaCha20 stream encryption and nonce-reuse pitfalls.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
